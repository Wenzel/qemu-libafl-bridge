/*
 * Nyx Intel PT tracing: a perf event on the vCPU thread, decoded by libxdc
 * into the coverage bitmap.
 *
 * With kvm_intel in PT_MODE_SYSTEM (the default, and the only mode on
 * current kernels) KVM leaves RTIT_CTL alone across VM entry, so a host PT
 * event on the vCPU thread also records guest execution, with PIP packets
 * visible. perf leaves three things to us:
 *
 *  - The stream holds host and guest execution. libxdc keeps only VMX
 *    non-root execution, keyed on the NR bit of PIP packets.
 *  - A re-enabled event does not restart at a PSB, and libxdc discards
 *    everything before the first PSB: each region gets a synthetic
 *    PSB+PSBEND prepended.
 *  - The AUX area is a ring: a region that wraps is joined in order, and
 *    libxdc wants a PT_TRACE_END byte behind the data.
 *
 * Ported from kAFL's QEMU-Nyx (nyx/pt.c, nyx/pt_perf.c, nyx/page_cache.c).
 *
 * Copyright (C) 2017 Sergej Schumilo
 * Copyright (C) 2026 Intel Corporation
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"

#include <libxdc.h>
#include <linux/perf_event.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

#include "qapi/error.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "system/hw_accel.h"
#include "system/system.h"
#include "target/i386/cpu.h"
#include "nyx.h"

#define PT_PMU_DIR       "/sys/bus/event_source/devices/intel_pt/"
#define PT_PARANOID_PATH "/proc/sys/kernel/perf_event_paranoid"
#define PT_MODE_PATH     "/sys/module/kvm_intel/parameters/pt_mode"

/* 4 MiB, the ToPA capacity of the Nyx KVM module. Must be a power of two. */
#define PT_AUX_PAGES  1024
/* Ring of PERF_RECORD_AUX records, read only for their "truncated" flag. */
#define PT_DATA_PAGES 8

/*
 * RTIT_CTL bits as exposed through attr.config. No CYC, MTC or TSC: libxdc
 * stops with decoder_unkown_packet on the packets they produce.
 */
#define PT_CFG_PT         (1ULL << 0)
#define PT_CFG_CR3_FILTER (1ULL << 7)
#define PT_CFG_NORETCOMP  (1ULL << 11)
#define PT_CFG_BRANCH     (1ULL << 13)
#define PT_CFG            (PT_CFG_PT | PT_CFG_BRANCH | PT_CFG_NORETCOMP)

#define PC_PAGE_SIZE 0x1000ULL

/* The page cache keys its hash table by page number in a pointer. */
QEMU_BUILD_BUG_ON(sizeof(gpointer) < sizeof(uint64_t));

/* 8 times PSB (02 82), then PSBEND (02 23). */
static const uint8_t pt_psb_header[18] = {
    0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82,
    0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82,
    0x02, 0x23,
};

static struct {
    uint8_t *bitmap;
    uint32_t bitmap_size;
    int dump_fd;
    const char *edge_path;
    GHashTable *edges;  /* PtEdge -> count, for one execution */
    bool edge_trace;

    uint32_t pmu_type;
    unsigned num_address_ranges;
    bool cr3_hw;

    uint64_t ip_filter[4][2];
    uint64_t cr3;

    int fd;
    struct perf_event_mmap_page *base;
    size_t base_size;
    uint8_t *aux;
    size_t aux_size;
    /* synthetic PSB + a whole ring + PT_TRACE_END */
    uint8_t *staging;

    libxdc_t *decoder;
    CPUState *cpu;      /* whose memory the decoder reads right now */
    bool enabled;
    NyxPtResult res;
} pt = { .dump_fd = -1, .fd = -1 };

/* Stop the event before its mappings go, and those before the fd. */
static void pt_event_close(void)
{
    if (pt.fd < 0) {
        return;
    }
    ioctl(pt.fd, PERF_EVENT_IOC_DISABLE, 0);
    qemu_set_fd_handler(pt.fd, NULL, NULL, NULL);
    if (pt.aux) {
        munmap(pt.aux, pt.aux_size);
    }
    if (pt.base) {
        munmap(pt.base, pt.base_size);
    }
    close(pt.fd);
    pt.fd = -1;
    pt.aux = NULL;
    pt.base = NULL;
    pt.enabled = false;
}

/*
 * No exit path leaves an enabled, mapped PT event to the kernel's process
 * teardown.
 */
static void pt_exit(Notifier *notifier, void *data)
{
    pt_event_close();
}

static Notifier pt_exit_notifier = { .notify = pt_exit };

static void pt_fatal(int err, const char *what)
{
    error_setg_errno(&error_fatal, err, "nyx: %s", what);
}

/*
 * Guest code pages for the decoder, shared by all workers of a campaign:
 * page_cache.addr is a list of guest virtual page addresses (uint64_t),
 * page_cache.dump holds the page contents in the same order, and
 * page_cache.lock is flock()ed around every update of the two.
 */
static struct {
    int fd_dump;
    int fd_addr;
    int fd_lock;
    GHashTable *lookup;   /* page number -> index into the files, plus 1 */
    uint8_t *data;
    size_t num_pages;
    uint64_t last_page;
    uint8_t *last_ptr;
} pc;

static void pc_flock(int op)
{
    if (RETRY_ON_EINTR(flock(pc.fd_lock, op)) < 0) {
        pt_fatal(errno, "page cache lock");
    }
}

static void pc_remap(size_t num_pages)
{
    if (pc.data) {
        munmap(pc.data, pc.num_pages * PC_PAGE_SIZE);
    }
    pc.data = mmap(NULL, num_pages * PC_PAGE_SIZE, PROT_READ, MAP_SHARED,
                   pc.fd_dump, 0);
    if (pc.data == MAP_FAILED) {
        pt_fatal(errno, "mmap of page_cache.dump");
    }
    pc.num_pages = num_pages;
    pc.last_page = UINT64_MAX;
}

/* Pick up the pages other workers added. Called with the lock held. */
static void pc_reload(void)
{
    size_t n = lseek(pc.fd_addr, 0, SEEK_END) / sizeof(uint64_t);
    uint64_t addr;

    if (n <= pc.num_pages) {
        return;
    }
    for (size_t i = pc.num_pages; i < n; i++) {
        if (pread(pc.fd_addr, &addr, sizeof(addr), i * sizeof(addr)) !=
            sizeof(addr)) {
            pt_fatal(errno, "read page_cache.addr");
        }
        /* low bits set: an entry QEMU-Nyx marked as unmapped */
        if (!(addr & (PC_PAGE_SIZE - 1))) {
            g_hash_table_insert(pc.lookup,
                                GSIZE_TO_POINTER(addr / PC_PAGE_SIZE),
                                GSIZE_TO_POINTER(i + 1));
        }
    }
    pc_remap(n);
}

/* Read a guest page and append it to the cache. Called with the lock held. */
static bool pc_append(uint64_t page)
{
    CPUX86State *env = cpu_env(pt.cpu);
    uint8_t buf[PC_PAGE_SIZE];
    uint64_t cr3;
    int ret;

    /*
     * The trace was recorded under the filter CR3, but the vCPU may have
     * stopped in any address space: walk the page tables of the traced one.
     */
    cpu_synchronize_state(pt.cpu);
    cr3 = env->cr[3];
    if (pt.cr3) {
        /* With paging off the address would be read as a physical one. */
        if (!(env->cr[0] & CR0_PG_MASK)) {
            return false;
        }
        env->cr[3] = pt.cr3;
    }
    ret = cpu_memory_rw_debug(pt.cpu, page, buf, sizeof(buf), false);
    env->cr[3] = cr3;
    if (ret) {
        return false;
    }

    if (pwrite(pc.fd_dump, buf, sizeof(buf), pc.num_pages * PC_PAGE_SIZE) !=
        sizeof(buf) ||
        pwrite(pc.fd_addr, &page, sizeof(page),
               pc.num_pages * sizeof(page)) != sizeof(page)) {
        pt_fatal(errno, "write to the page cache");
    }
    g_hash_table_insert(pc.lookup, GSIZE_TO_POINTER(page / PC_PAGE_SIZE),
                        GSIZE_TO_POINTER(pc.num_pages + 1));
    pc_remap(pc.num_pages + 1);
    return true;
}

/* libxdc callback: host pointer to the guest code page holding @addr. */
static void *pc_fetch(void *opaque, uint64_t addr, bool *success)
{
    uint64_t page = addr & ~(PC_PAGE_SIZE - 1);
    gpointer key = GSIZE_TO_POINTER(page / PC_PAGE_SIZE);
    size_t idx;

    if (page != pc.last_page) {
        idx = GPOINTER_TO_SIZE(g_hash_table_lookup(pc.lookup, key));
        if (!idx) {
            pc_flock(LOCK_EX);
            pc_reload();
            idx = GPOINTER_TO_SIZE(g_hash_table_lookup(pc.lookup, key));
            if (!idx && pc_append(page)) {
                idx = pc.num_pages;
            }
            pc_flock(LOCK_UN);
        }
        if (!idx) {
            *success = false;
            return NULL;
        }
        pc.last_page = page;
        pc.last_ptr = pc.data + (idx - 1) * PC_PAGE_SIZE;
    }
    *success = true;
    return pc.last_ptr;
}

static bool pc_init(const char *workdir, Error **errp)
{
    static const char *const ext[] = { "dump", "addr", "lock" };
    int *const fd[] = { &pc.fd_dump, &pc.fd_addr, &pc.fd_lock };

    for (int i = 0; i < ARRAY_SIZE(ext); i++) {
        g_autofree char *path = g_strdup_printf("%s/page_cache.%s", workdir,
                                                ext[i]);

        *fd[i] = qemu_create(path, O_RDWR, 0644, errp);
        if (*fd[i] < 0) {
            return false;
        }
    }
    pc.lookup = g_hash_table_new(NULL, NULL);
    pc.last_page = UINT64_MAX;
    return true;
}

static bool pt_read_u64(const char *path, uint64_t *val)
{
    g_autofree char *buf = NULL;
    const char *end;

    /* the files end in a newline */
    return g_file_get_contents(path, &buf, NULL, NULL) &&
           !qemu_strtou64(buf, &end, 10, val);
}

static long pt_perf_event_open(struct perf_event_attr *attr, pid_t tid)
{
    return syscall(__NR_perf_event_open, attr, tid, -1, -1,
                   PERF_FLAG_FD_CLOEXEC);
}

/*
 * Can this kernel program IA32_RTIT_CR3_MATCH through perf? The interface
 * is the cr3_filter format bit plus the match value in attr.config1; a
 * kernel without it rejects the config bit with EINVAL.
 */
static bool pt_probe_cr3_filter(void)
{
    struct perf_event_attr attr = {
        .size = sizeof(attr),
        .type = pt.pmu_type,
        .config = PT_CFG | PT_CFG_CR3_FILTER,
        .config1 = 0x1000,
        .disabled = 1,
    };
    uint64_t cap;
    long fd;

    if (!pt_read_u64(PT_PMU_DIR "caps/cr3_filtering", &cap) || !cap) {
        return false;
    }
    fd = pt_perf_event_open(&attr, 0);
    if (fd < 0) {
        return false;
    }
    close(fd);
    return true;
}

/*
 * Everything checked here would otherwise show up as silently empty or
 * degraded coverage.
 */
static bool pt_preflight(Error **errp)
{
    uint64_t val;

    if (libxdc_get_release_version() != 2) {
        error_setg(errp, "nyx: libxdc release %u, need 2",
                   libxdc_get_release_version());
        return false;
    }
    if (!pt_read_u64(PT_PMU_DIR "type", &val)) {
        error_setg(errp, "nyx: " PT_PMU_DIR "type is not readable: "
                   "no intel_pt PMU on this host");
        return false;
    }
    pt.pmu_type = val;

    if (pt_read_u64(PT_PARANOID_PATH, &val) && val > 1 && geteuid()) {
        error_setg(errp, "nyx: perf_event_paranoid is %" PRIu64 "; tracing "
                   "kernel and guest execution needs <= 1", val);
        error_append_hint(errp,
                          "Try: sysctl -w kernel.perf_event_paranoid=1\n");
        return false;
    }
    /* Absent on current kernels, where PT_MODE_SYSTEM is hardwired. */
    if (pt_read_u64(PT_MODE_PATH, &val) && val != 0) {
        error_setg(errp, "nyx: kvm_intel pt_mode is %" PRIu64 "; in "
                   "host-guest mode the guest trace never reaches a host "
                   "perf event. Reload kvm_intel with pt_mode=0", val);
        return false;
    }

    if (pt_read_u64(PT_PMU_DIR "caps/num_address_ranges", &val)) {
        pt.num_address_ranges = val;
    }
    return true;
}

/*
 * Hardware IP ranges only reduce trace volume: libxdc applies all four
 * ranges in software, so a range the PMU cannot take is left to it. The
 * kernel accepts only host kernel addresses here, so the ranges of a
 * user space target are always refused.
 */
static void pt_event_set_ip_filter(void)
{
    g_autoptr(GString) filter = g_string_new(NULL);
    unsigned n = 0;

    for (int i = 0; i < 4 && n < pt.num_address_ranges; i++) {
        uint64_t start = pt.ip_filter[i][0], end = pt.ip_filter[i][1];

        if (start && end > start) {
            g_string_append_printf(filter, "%sfilter 0x%" PRIx64 "/0x%" PRIx64,
                                   n++ ? "," : "", start, end - start);
        }
    }
    if (n && ioctl(pt.fd, PERF_EVENT_IOC_SET_FILTER, filter->str) < 0) {
        warn_report_once("nyx: perf refused the IP filter \"%s\" (%s); "
                         "filtering in the decoder only", filter->str,
                         strerror(errno));
    }
}

/*
 * The CR3 match value can only be given when the event is opened, and PT
 * is exclusive per thread: nyx_pt_set_cr3() closes the event, then reopens.
 */
static void pt_wakeup(void *opaque);

static void pt_event_open(CPUState *cpu)
{
    /*
     * exclude_kernel must stay clear: guest execution is recorded while the
     * host is in ring 0. exclude_guest/exclude_host have no effect on this
     * PMU; host and guest are told apart by the decoder.
     */
    struct perf_event_attr attr = {
        .size = sizeof(attr),
        .type = pt.pmu_type,
        .config = PT_CFG,
        .disabled = 1,
    };
    size_t page_size = qemu_real_host_page_size();

    pt.aux_size = PT_AUX_PAGES * page_size;
    /*
     * The kernel places its stop marker when it issues a wakeup, from the
     * aux_tail of that moment. With a wakeup per quarter the reader has
     * moved the tail before the next marker is placed; with the default
     * of one half the second marker would always be a stop.
     */
    attr.aux_watermark = pt.aux_size / 4;

    if (pt.cr3_hw && pt.cr3) {
        attr.config |= PT_CFG_CR3_FILTER;
        attr.config1 = pt.cr3;
    }

    /*
     * cpu -1: the event follows the vCPU thread across host CPUs.
     *
     * EBUSY: PT is exclusive per thread, and the event pt_event_close() just
     * closed lives on while the main loop sleeps in poll() on its fd. The
     * notify from qemu_set_fd_handler() ends that poll within microseconds;
     * anything that holds PT for a second is someone else's event.
     */
    for (int i = 0; ; i++) {
        pt.fd = pt_perf_event_open(&attr, cpu->thread_id);
        if (pt.fd >= 0 || errno != EBUSY || i == 1000) {
            break;
        }
        g_usleep(1000);
    }
    if (pt.fd < 0) {
        pt_fatal(errno, "perf_event_open(intel_pt)");
    }

    pt.base_size = (1 + PT_DATA_PAGES) * page_size;
    pt.base = mmap(NULL, pt.base_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                   pt.fd, 0);
    if (pt.base == MAP_FAILED) {
        pt.base = NULL;
        pt_fatal(errno, "mmap of the perf event");
    }
    pt.base->aux_offset = pt.base_size;
    pt.base->aux_size = pt.aux_size;
    /*
     * A writable AUX mapping selects "stop when full" and makes the kernel
     * honour aux_tail; a read-only one would overwrite old data silently.
     */
    pt.aux = mmap(NULL, pt.aux_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                  pt.fd, pt.base_size);
    if (pt.aux == MAP_FAILED) {
        pt.aux = NULL;
        pt_fatal(errno, "mmap of the PT AUX area");
    }

    if (!pt.staging) {
        pt.staging = g_malloc(sizeof(pt_psb_header) + pt.aux_size + 1);
        memcpy(pt.staging, pt_psb_header, sizeof(pt_psb_header));
    }
    pt_event_set_ip_filter();
    qemu_set_fd_handler(pt.fd, pt_wakeup, NULL, cpu);
}

/*
 * Consume the perf records. True if the kernel reported that it dropped
 * trace data (AUX area full) since the last call.
 */
static bool pt_trace_lost(void)
{
    uint8_t *data = (uint8_t *)pt.base + pt.base->data_offset;
    uint64_t mask = pt.base->data_size - 1;
    uint64_t head = qatomic_load_acquire(&pt.base->data_head);
    uint64_t tail = pt.base->data_tail;
    bool lost = false;
    struct {
        struct perf_event_header header;
        uint64_t aux_offset;
        uint64_t aux_size;
        uint64_t flags;
    } rec;

    while (tail < head) {
        /* a record may wrap around the end of the ring */
        for (size_t i = 0; i < sizeof(rec); i++) {
            ((uint8_t *)&rec)[i] = data[(tail + i) & mask];
        }
        if (rec.header.type == PERF_RECORD_LOST ||
            (rec.header.type == PERF_RECORD_AUX &&
             (rec.flags & PERF_AUX_FLAG_TRUNCATED))) {
            lost = true;
        }
        if (!rec.header.size) {
            break;
        }
        tail += rec.header.size;
    }
    qatomic_store_release(&pt.base->data_tail, head);
    return lost;
}

/*
 * Move [aux_tail, aux_head) behind the synthetic PSB in the staging buffer.
 * Always the whole range: a region that starts in the middle of a packet
 * would have nothing for libxdc to resynchronise on. Returns the number of
 * bytes to decode.
 */
static size_t pt_stage(void)
{
    uint64_t head = qatomic_load_acquire(&pt.base->aux_head);
    uint64_t tail = pt.base->aux_tail;
    uint64_t avail = head - tail;
    uint8_t *dst = pt.staging + sizeof(pt_psb_header);
    size_t begin, first;

    if (!avail) {
        return 0;
    }
    if (avail > pt.aux_size) {
        pt.res.overflow = true;
        avail = pt.aux_size;
    }
    begin = (head - avail) % pt.aux_size;
    first = MIN(avail, pt.aux_size - begin);
    memcpy(dst, pt.aux + begin, first);
    memcpy(dst + first, pt.aux, avail - first);
    dst[avail] = PT_TRACE_END;

    qatomic_store_release(&pt.base->aux_tail, head);
    return sizeof(pt_psb_header) + avail;
}

/* Decode what the kernel has published so far. Called with the BQL held. */
static void pt_drain(CPUState *cpu)
{
    size_t len;

    if (pt_trace_lost()) {
        pt.res.overflow = true;
    }
    len = pt_stage();
    /* After a page fault the decoder has lost its place in this execution. */
    if (!len || pt.res.page_fault) {
        return;
    }
    pt.res.trace_size += len;
    if (pt.dump_fd >= 0 &&
        qemu_write_full(pt.dump_fd, pt.staging, len) != len) {
        pt_fatal(errno, "write to the PT dump");
    }

    pt.cpu = cpu;
    switch (libxdc_decode(pt.decoder, pt.staging, len)) {
    case decoder_success:
        break;
    case decoder_success_pt_overflow:
        pt.res.overflow = true;
        break;
    case decoder_page_fault:
        pt.res.page_fault = true;
        pt.res.page_fault_addr = libxdc_get_page_fault_addr(pt.decoder);
        break;
    case decoder_error:
    case decoder_unkown_packet:
        warn_report_once("nyx: libxdc could not decode a PT region");
        pt.res.overflow = true;
        break;
    }
}

/* vCPU thread, outside KVM_RUN, BQL held. */
static void pt_drain_work(CPUState *cpu, run_on_cpu_data data)
{
    if (pt.enabled) {
        pt_drain(cpu);
    }
}

/*
 * The perf fd becomes readable at every AUX watermark. A guest can stay in
 * KVM_RUN for much longer than the area takes to fill up, when the kernel
 * disables the event: get the vCPU out to make room.
 */
static void pt_wakeup(void *opaque)
{
    async_run_on_cpu(opaque, pt_drain_work, RUN_ON_CPU_NULL);
}

typedef struct PtEdge {
    uint64_t from, to;
} PtEdge;

static guint pt_edge_hash(gconstpointer key)
{
    const PtEdge *e = key;

    return g_int64_hash(&e->from) ^ (g_int64_hash(&e->to) * 31);
}

static gboolean pt_edge_equal(gconstpointer a, gconstpointer b)
{
    return !memcmp(a, b, sizeof(PtEdge));
}

static void pt_edge(void *opaque, disassembler_mode_t mode, uint64_t from,
                    uint64_t to)
{
    PtEdge e = { from, to };
    size_t count = GPOINTER_TO_SIZE(g_hash_table_lookup(pt.edges, &e));

    /* An existing key is kept and the new copy freed. */
    g_hash_table_insert(pt.edges, g_memdup2(&e, sizeof(e)),
                        GSIZE_TO_POINTER(count + 1));
}

/* The file format of QEMU-Nyx's edge_cb_trace, in no particular order. */
static void pt_edges_write(void)
{
    g_autoptr(GString) out = g_string_new(NULL);
    GHashTableIter it;
    gpointer key, count;

    g_hash_table_iter_init(&it, pt.edges);
    while (g_hash_table_iter_next(&it, &key, &count)) {
        const PtEdge *e = key;

        g_string_append_printf(out, "%" PRIx64 ",%" PRIx64 ",%zx\n", e->from,
                               e->to, GPOINTER_TO_SIZE(count));
    }
    if (!g_file_set_contents(pt.edge_path, out->str, out->len, NULL)) {
        pt_fatal(errno, "write of the edge trace");
    }
}

static void pt_count_bb(void *opaque, disassembler_mode_t mode,
                        uint64_t start, uint64_t end)
{
    pt.res.bb_coverage++;
}

bool nyx_pt_init(const NyxPtConfig *cfg, Error **errp)
{
    bool hw;

    if (!pt_preflight(errp)) {
        return false;
    }

    hw = pt_probe_cr3_filter();
    if (!cfg->cr3_filter_mode) {
        pt.cr3_hw = hw;
    } else if (!strcmp(cfg->cr3_filter_mode, "hw")) {
        if (!hw) {
            error_setg(errp, "nyx: CR3 filter mode 'hw' needs a CPU with PT "
                       "CR3 filtering and a kernel whose intel_pt PMU has "
                       "the cr3_filter format bit");
            return false;
        }
        pt.cr3_hw = true;
    }
    info_report("nyx: Intel PT through perf, CR3 filter mode %s",
                pt.cr3_hw ? "hw" : "sw");

    if (!pc_init(cfg->workdir, errp)) {
        return false;
    }
    if (cfg->dump_pt_trace) {
        g_autofree char *path = g_strdup_printf("%s/pt_trace_dump_%u",
                                                cfg->workdir, cfg->worker_id);

        pt.dump_fd = qemu_create(path, O_WRONLY | O_TRUNC | O_APPEND, 0644,
                                 errp);
        if (pt.dump_fd < 0) {
            return false;
        }
    }
    pt.bitmap = cfg->bitmap;
    pt.bitmap_size = cfg->bitmap_size;
    pt.edge_path = cfg->edge_trace_path;
    if (pt.edge_path) {
        pt.edges = g_hash_table_new_full(pt_edge_hash, pt_edge_equal, g_free,
                                         NULL);
    }

    qemu_add_exit_notifier(&pt_exit_notifier);
    return true;
}

void nyx_pt_set_ip_filter(unsigned n, uint64_t start, uint64_t end)
{
    g_assert(n < 4 && !pt.decoder);
    pt.ip_filter[n][0] = start;
    pt.ip_filter[n][1] = end;
}

void nyx_pt_set_cr3(CPUState *cpu, uint64_t cr3)
{
    g_assert(!pt.enabled);
    if (cr3 == pt.cr3) {
        return;
    }
    pt.cr3 = cr3;
    if (pt.cr3_hw) {
        pt_event_close();
        pt_event_open(cpu);
    } else if (pt.decoder) {
        libxdc_enable_cr3_filter(pt.decoder, cr3 != 0, cr3);
    }
}

void nyx_pt_set_edge_trace(bool on)
{
    g_assert(pt.edge_path);
    pt.edge_trace = on;
    if (pt.decoder) {
        if (on) {
            libxdc_enable_tracing(pt.decoder);
        } else {
            libxdc_disable_tracing(pt.decoder);
        }
    }
}

void nyx_pt_start_session(CPUState *cpu)
{
    g_assert(!pt.decoder && !pt.enabled);

    /* Reopen, so that the IP ranges set since are applied to the event. */
    pt_event_close();
    pt_event_open(cpu);

    pt.decoder = libxdc_init(pt.ip_filter, pc_fetch, NULL, pt.bitmap,
                             pt.bitmap_size);
    if (!pt.decoder || pt.decoder == (void *)-1) {
        pt_fatal(0, "libxdc_init() failed");
    }
    libxdc_enable_nr_filter(pt.decoder, true);
    if (!pt.cr3_hw) {
        libxdc_enable_cr3_filter(pt.decoder, pt.cr3 != 0, pt.cr3);
    }
    libxdc_register_bb_callback(pt.decoder, pt_count_bb, NULL);
    if (pt.edge_path) {
        libxdc_register_edge_callback(pt.decoder, pt_edge, NULL);
        nyx_pt_set_edge_trace(pt.edge_trace);
    }
}

void nyx_pt_start(void)
{
    g_assert(pt.decoder);

    /* Only a stopped event has published all of its data. */
    if (pt.enabled && ioctl(pt.fd, PERF_EVENT_IOC_DISABLE, 0) < 0) {
        pt_fatal(errno, "PERF_EVENT_IOC_DISABLE");
    }

    memset(pt.bitmap, 0, pt.bitmap_size);
    pt.res = (NyxPtResult){ 0 };
    if (pt.edges) {
        g_hash_table_remove_all(pt.edges);
    }
    if (pt.dump_fd >= 0 && ftruncate(pt.dump_fd, 0) < 0) {
        pt_fatal(errno, "truncate the PT dump");
    }

    /*
     * Drop what is left in the rings: the tail of the last execution that
     * the decoder gave up on, and nothing that belongs to the next one.
     */
    qatomic_store_release(&pt.base->aux_tail,
                          qatomic_load_acquire(&pt.base->aux_head));
    qatomic_store_release(&pt.base->data_tail,
                          qatomic_load_acquire(&pt.base->data_head));

    if (ioctl(pt.fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
        pt_fatal(errno, "PERF_EVENT_IOC_ENABLE");
    }
    pt.enabled = true;
}

void nyx_pt_stop(CPUState *cpu, NyxPtResult *res)
{
    if (!pt.enabled) {
        *res = (NyxPtResult){ 0 };
        return;
    }
    if (ioctl(pt.fd, PERF_EVENT_IOC_DISABLE, 0) < 0) {
        pt_fatal(errno, "PERF_EVENT_IOC_DISABLE");
    }
    pt.enabled = false;
    pt_drain(cpu);
    if (pt.edge_trace) {
        pt_edges_write();
    }
    *res = pt.res;
}
