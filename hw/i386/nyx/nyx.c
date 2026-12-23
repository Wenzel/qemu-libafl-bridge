/*
 * Nyx fuzzing device.
 *
 * Connects a kAFL frontend to an agent running in the guest:
 *  - frontend: shared-memory files in the workdir (payload, coverage bitmap,
 *    auxiliary buffer) and a one-byte ping-pong on a chardev;
 *  - agent: hypercalls, issued as an outl of NYX_HYPERCALL_MAGIC to the VMware
 *    backdoor port with the hypercall id in RBX and its argument in RCX.
 *
 * The I/O handler runs on the vCPU thread and never saves or loads VM state,
 * because KVM only completes the "out" on the next KVM_RUN. Work that needs
 * the VM stopped is recorded in NyxState.request and followed by vm_stop();
 * the vm-change-state handler then schedules nyx_bh(), which runs on the main
 * thread and ends with vm_start(). The root snapshot is therefore taken, and
 * the guest always resumes, just past the hypercall.
 *
 * A hypercall that ends the execution, as nearly every execution does, skips
 * the two trips through the main loop: it queues nyx_restore_on_vcpu() on its
 * own vCPU, which runs after the KVM_RUN that completes the "out".
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "block/block.h"
#include "chardev/char-fe.h"
#include "hw/i386/vmport.h"
#include "hw/isa/isa.h"
#include "hw/qdev-properties.h"
#include "hw/qdev-properties-system.h"
#include "system/cpu-timers.h"
#include "system/hw_accel.h"
#include "system/kvm.h"
#include "system/runstate.h"
#include "system/runstate-action.h"
#include "cpu.h"
#include "nyx.h"
#include "aux-buffer.h"

#define NYX_PORT             0x5658
#define NYX_HYPERCALL_MAGIC  0x8080801f
#define NYX_PING             'x'
#define NYX_PAGE_SIZE        0x1000
#define NYX_IJON_SIZE        0x1000
#define NYX_NO_WORKER        0xffff
#define NYX_IP_FILTERS       4
#define NYX_AGENT_IP_FILTERS 2 /* RANGE_SUBMIT may only set the first two */

/* Hypercall ids (RBX). Every other id aborts the fuzzing session. */
enum {
    NYX_HC_ACQUIRE              = 0,
    NYX_HC_GET_PAYLOAD          = 1,
    NYX_HC_RELEASE              = 4,
    NYX_HC_SUBMIT_CR3           = 5,
    NYX_HC_PANIC                = 8,
    NYX_HC_KASAN                = 9,
    NYX_HC_LOCK                 = 10,
    NYX_HC_NEXT_PAYLOAD         = 12,
    NYX_HC_PRINTF               = 13,
    NYX_HC_USER_SUBMIT_MODE     = 17,
    NYX_HC_USER_FAST_ACQUIRE    = 18,
    NYX_HC_USER_ABORT           = 20,
    NYX_HC_RANGE_SUBMIT         = 29,
    NYX_HC_PANIC_EXTENDED       = 32,
    NYX_HC_GET_HOST_CONFIG      = 35,
    NYX_HC_SET_AGENT_CONFIG     = 36,
    NYX_HC_DUMP_FILE            = 37,
    NYX_HC_REQ_STREAM_DATA_BULK = 38,
};

/* Structures the agent passes by guest virtual address (examples/nyx_api.h). */

#define NYX_HOST_MAGIC    0x4878794e
#define NYX_HOST_VERSION  2
#define NYX_AGENT_MAGIC   0x4178794e
#define NYX_AGENT_VERSION 1
#define NYX_MODE_64       0
#define NYX_MODE_32       1

typedef struct NyxHostConfig {
    uint32_t magic;
    uint32_t version;
    uint32_t bitmap_size;
    uint32_t ijon_bitmap_size;
    uint32_t payload_buffer_size;
    uint32_t worker_id;
} QEMU_PACKED NyxHostConfig;

typedef struct NyxAgentConfig {
    uint32_t magic;
    uint32_t version;
    uint8_t timeout_detection;
    uint8_t tracing;
    uint8_t ijon_tracing;
    uint8_t non_reload_mode;
    uint64_t trace_buffer_vaddr;
    uint64_t ijon_trace_buffer_vaddr;
    uint32_t coverage_bitmap_size;
    uint32_t input_buffer_size;
    uint8_t dump_payloads;
} QEMU_PACKED NyxAgentConfig;

typedef struct NyxDumpFile {
    uint64_t name_ptr;
    uint64_t data_ptr;
    uint64_t bytes;
    uint8_t append;
} QEMU_PACKED NyxDumpFile;

typedef struct NyxReqDataBulk {
    char name[256];
    uint64_t num_addrs;
    uint64_t addrs[479];
} QEMU_PACKED NyxReqDataBulk;

QEMU_BUILD_BUG_ON(sizeof(NyxReqDataBulk) != NYX_PAGE_SIZE);

/* Work for nyx_bh() or nyx_restore_on_vcpu(), which needs the VM stopped. */
typedef enum NyxRequest {
    NYX_REQ_NONE,
    NYX_REQ_SNAPSHOT,   /* take the root snapshot */
    NYX_REQ_RESTORE,    /* the hypercall handler ended the execution */
    NYX_REQ_TIMEOUT,    /* the timer ends the execution */
    NYX_REQ_GUEST_STOP, /* the guest shut down, reset or panicked */
} NyxRequest;

OBJECT_DECLARE_SIMPLE_TYPE(NyxState, NYX)

struct NyxState {
    ISADevice parent_obj;

    MemoryRegion io;
    CharFrontend chr;
    char *workdir;
    char *sharedir;
    uint32_t worker_id;
    uint32_t bitmap_size;
    uint32_t input_buffer_size;
    char *ip_filter[NYX_IP_FILTERS][2];
    bool dump_pt_trace;
    bool edge_cb_trace;
    bool verify_restore;
    char *pt_cr3_filter_mode;

    NyxPtConfig pt;
    NyxAuxBuffer *aux;
    uint8_t *payload;         /* u32 length, then the input: written by the frontend */
    GHashTable *shared_files; /* sharedir file name -> FILE *, open for chunked reads */
    QEMUBH *bh;
    QEMUTimer *timer;         /* execution timeout */
    Notifier suspend_notifier;

    bool ip_filter_set[NYX_IP_FILTERS];
    bool init_state;          /* until the agent's first RELEASE */
    bool host_config_done;
    bool agent_config_done;
    bool fuzzing;             /* the root snapshot exists */
    bool in_exec;             /* between ACQUIRE and the end of the execution */
    bool fast_acquire;        /* root snapshot taken inside USER_FAST_ACQUIRE */
    uint64_t fast_acquire_arg;
    NyxRequest request;
    bool stale_shutdown;      /* a shutdown request was pending at vm_start() */
    uint64_t payload_vaddr;   /* from GET_PAYLOAD; 0 until then */
    uint64_t parent_cr3;      /* address space that called GET_PAYLOAD */
    bool reload_mode;         /* restore the root snapshot after every RELEASE */
    int64_t timeout_us;       /* budget of one execution; 0 disables the timeout */
    int64_t exec_start_us;
};

/* Frontend sync */

static void nyx_set_misc(NyxState *s, uint8_t code, const char *msg, size_t len)
{
    len = MIN(len, sizeof(s->aux->misc.data));
    s->aux->misc.len = len;
    memcpy(s->aux->misc.data, msg, len);
    s->aux->result.exec_result_code = code;
}

/* Tell the frontend that the aux buffer is valid, block until it answers. */
static void nyx_ping(NyxState *s)
{
    uint8_t c = NYX_PING;

    s->aux->result.exec_done = 1;
    qemu_chr_fe_write_all(&s->chr, &c, 1);
    do {
        /* A frontend that is gone fails the write too, and reads as EOF. */
        if (qemu_chr_fe_read_all(&s->chr, &c, 1) != 1 || c == 'E') {
            exit(0);
        }
    } while (c != NYX_PING);
}

/* Report a fatal condition to the frontend instead of fuzzing on wrongly. */
static G_NORETURN G_GNUC_PRINTF(2, 3)
void nyx_abort(NyxState *s, const char *fmt, ...)
{
    va_list ap;
    char *msg;

    va_start(ap, fmt);
    msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);

    error_report("nyx: %s", msg);
    nyx_set_misc(s, NYX_RC_ABORTED, msg, strlen(msg));
    nyx_ping(s);
    exit(1);
}

static void nyx_config_rescan(NyxState *s)
{
    NyxAuxConfig *c = &s->aux->config;

    if (!c->changed) {
        return;
    }
    /* trace_mode asks for what dump_pt_trace and edge_cb_trace provide. */
    if (c->redqueen_mode || c->page_dump_mode ||
        (c->trace_mode && !s->dump_pt_trace && !s->edge_cb_trace) ||
        c->protect_payload_buffer || c->discard_tmp_snapshot) {
        nyx_abort(s, "unsupported frontend request (redqueen_mode=%u "
                  "trace_mode=%u page_dump_mode=%u protect_payload_buffer=%u "
                  "discard_tmp_snapshot=%u)", c->redqueen_mode, c->trace_mode,
                  c->page_dump_mode, c->protect_payload_buffer,
                  c->discard_tmp_snapshot);
    }
    if (s->edge_cb_trace) {
        nyx_pt_set_edge_trace(c->trace_mode);
    }
    s->timeout_us = c->timeout_sec * 1000000LL + c->timeout_usec;
    s->reload_mode = c->reload_mode;
    c->changed = 0;
}

/* Hand the aux buffer to the frontend and wait for it. BQL held. */
static void nyx_sync(NyxState *s)
{
    bool armed = timer_pending(s->timer);
    int64_t start = qemu_clock_get_us(QEMU_CLOCK_REALTIME);

    /* The frontend's time is not the execution's (hprintf during a run). */
    timer_del(s->timer);
    nyx_ping(s);
    nyx_config_rescan(s);
    s->aux->result.exec_result_code = NYX_RC_SUCCESS;
    s->aux->result.pt_overflow = 0;
    s->exec_start_us += qemu_clock_get_us(QEMU_CLOCK_REALTIME) - start;
    if (armed && s->timeout_us) {
        timer_mod(s->timer, s->exec_start_us + s->timeout_us);
    }
}

/* Guest memory */

/* A buffer the agent hands over must be mapped: anything else is its bug. */
static void nyx_guest_rw(NyxState *s, CPUState *cpu, uint64_t addr, void *buf,
                         size_t len, bool is_write, const char *what)
{
    if (cpu_memory_rw_debug(cpu, addr, buf, len, is_write)) {
        nyx_abort(s, "%s: cannot %s guest memory at 0x%" PRIx64, what,
                  is_write ? "write" : "read", addr);
    }
}

/*
 * Copy a guest string of at most @size bytes, without its terminator. An
 * unmapped page ends the string. Returns its length, -1 if nothing is mapped.
 */
static ssize_t nyx_guest_string(CPUState *cpu, uint64_t addr, char *buf,
                                size_t size)
{
    size_t len = 0;

    while (len < size) {
        size_t n = MIN(size - len,
                       NYX_PAGE_SIZE - ((addr + len) & (NYX_PAGE_SIZE - 1)));
        char *nul;

        if (cpu_memory_rw_debug(cpu, addr + len, buf + len, n, false)) {
            return len ? (ssize_t)len : -1;
        }
        nul = memchr(buf + len, 0, n);
        if (nul) {
            return nul - buf;
        }
        len += n;
    }
    return len;
}

/* The text of PRINTF, USER_ABORT and PANIC_EXTENDED, for the misc area. */
static size_t nyx_guest_message(CPUState *cpu, uint64_t addr,
                                char buf[sizeof_field(NyxAuxMisc, data)])
{
    size_t size = sizeof_field(NyxAuxMisc, data);
    ssize_t len = nyx_guest_string(cpu, addr, buf, size);

    if (len < 0) {
        len = snprintf(buf, size, "<unreadable guest string at 0x%" PRIx64 ">\n",
                       addr);
    }
    return len;
}

/* Execution flow */

static void nyx_request(NyxState *s, NyxRequest request)
{
    s->request = request;
    vm_stop(RUN_STATE_PAUSED);
}

static void nyx_restore_on_vcpu(CPUState *cpu, run_on_cpu_data data);

/* The hypercall handler ended the execution. */
static void nyx_request_restore(NyxState *s, CPUState *cpu)
{
    /* Set until the restore is served: the timeout then leaves it alone. */
    s->request = NYX_REQ_RESTORE;
    /*
     * Queued work makes the vCPU leave its next KVM_RUN at once, which is
     * all KVM needs to complete the "out", and runs before the one after.
     */
    async_run_on_cpu(cpu, nyx_restore_on_vcpu, RUN_ON_CPU_HOST_PTR(s));
}

static void nyx_acquire(NyxState *s)
{
    if (s->fuzzing) {
        nyx_pt_start();
        s->in_exec = true;
    }
}

static void nyx_submit_cr3(NyxState *s, CPUState *cpu, uint64_t arg)
{
    if (s->in_exec) {
        nyx_abort(s, "SUBMIT_CR3 during an execution is not supported");
    }
    /* Ring 3 cannot read CR3: UINT64_MAX means "the caller of GET_PAYLOAD". */
    nyx_pt_set_cr3(cpu, arg == UINT64_MAX ? s->parent_cr3 : arg & ~0xfffULL);
}

/*
 * Fetch the next payload into the agent's buffer. The vCPU must be in the
 * address space that called GET_PAYLOAD, which holds right after NEXT_PAYLOAD.
 */
static void nyx_load_payload(NyxState *s, CPUState *cpu)
{
    uint32_t len = MIN((uint32_t)ldl_le_p(s->payload),
                       s->input_buffer_size - sizeof(uint32_t));

    cpu_synchronize_state(cpu);
    nyx_guest_rw(s, cpu, s->payload_vaddr, s->payload, sizeof(len) + len, true,
                 "payload buffer");
}

static void nyx_start_clock(NyxState *s)
{
    s->exec_start_us = qemu_clock_get_us(QEMU_CLOCK_REALTIME);
    if (s->timeout_us) {
        timer_mod(s->timer, s->exec_start_us + s->timeout_us);
    }
}

/*
 * Stop tracing, fill the result the next sync reports. The timeout stays
 * armed: without a reload the guest runs on to NEXT_PAYLOAD and may hang on
 * the way.
 */
static void nyx_end_exec(NyxState *s, CPUState *cpu, uint8_t code)
{
    NyxAuxResult *r = &s->aux->result;
    int64_t runtime = qemu_clock_get_us(QEMU_CLOCK_REALTIME) - s->exec_start_us;
    NyxPtResult pt;

    nyx_pt_stop(cpu, &pt);
    s->in_exec = false;

    r->exec_result_code = code;
    r->pt_trace_size = pt.trace_size;
    r->bb_coverage = pt.bb_coverage;
    r->pt_overflow = pt.overflow;
    r->page_not_found = pt.page_fault;
    r->page_addr = pt.page_fault_addr;
    r->runtime_sec = runtime / 1000000;
    r->runtime_usec = runtime % 1000000;
}

/* A crash always costs a restore: the guest cannot be trusted to carry on. */
static void nyx_crash(NyxState *s, CPUState *cpu, uint8_t code,
                      const char *reason, size_t len)
{
    if (!s->fuzzing) {
        nyx_abort(s, "agent crashed before the fuzzing loop started: %.*s",
                  (int)len, reason);
    }
    nyx_set_misc(s, code, reason, len);
    nyx_end_exec(s, cpu, code);
    nyx_request_restore(s, cpu);
}

/*
 * The VM stopped by itself. Whatever the guest did to get there, it did not
 * reach RELEASE: a crash, as in QEMU-Nyx.
 */
static void nyx_guest_stop(NyxState *s, CPUState *cpu)
{
    const char *reason =
        runstate_check(RUN_STATE_GUEST_PANICKED) ? "GUEST PANIC\n" :
        runstate_check(RUN_STATE_INTERNAL_ERROR) ? "KVM INTERNAL ERROR\n" :
        runstate_check(RUN_STATE_SUSPENDED) ? "GUEST SUSPEND\n" :
        "GUEST RESET OR SHUTDOWN\n";

    if (!s->fuzzing) {
        nyx_abort(s, "guest stopped before the fuzzing loop started: %s",
                  reason);
    }
    nyx_set_misc(s, NYX_RC_CRASH, reason, strlen(reason));
    nyx_end_exec(s, cpu, NYX_RC_CRASH);
}

/* Report what stopped the VM, then set up the next execution. */
static void nyx_next_exec(NyxState *s, NyxRequest request)
{
    NyxAuxResult *r = &s->aux->result;
    CPUState *cpu = first_cpu;

    if (request == NYX_REQ_SNAPSHOT) {
        nyx_pt_start_session(cpu);
        nyx_snapshot_create();
        s->fuzzing = true;
        r->state = NYX_STATE_FUZZING;
    } else if (request == NYX_REQ_TIMEOUT) {
        nyx_end_exec(s, cpu, NYX_RC_TIMEOUT);
    } else if (request == NYX_REQ_GUEST_STOP) {
        nyx_guest_stop(s, cpu);
    }
    if (runstate_check(RUN_STATE_SUSPENDED)) {
        /*
         * A suspend only pauses the vCPUs. Stop the VM properly for the
         * restore, and keep vm_start() from going back to the suspend.
         */
        vm_stop(RUN_STATE_PAUSED);
        vm_set_suspended(false);
    }
    nyx_sync(s);

    /*
     * The restore ends by setting the guest TSC, which then runs in host
     * time: nothing slow, the frontend least of all, may come between
     * nyx_snapshot_resume() and the guest running again. The payload goes in
     * before it, while the vCPU state need not be read back from KVM.
     * The restore also precedes the first execution, so that all of them start
     * from the same just-restored state. dirty_pages thus reaches the frontend
     * with the result of the execution that follows the restore.
     */
    r->dirty_pages = nyx_snapshot_restore();
    r->reloaded = 1;
    nyx_load_payload(s, cpu);
    if (s->fast_acquire) {
        /* The guest resumes after USER_FAST_ACQUIRE: do its second half. */
        nyx_submit_cr3(s, cpu, s->fast_acquire_arg);
        nyx_acquire(s);
    }
    nyx_snapshot_resume();
    if (s->verify_restore) {
        g_autofree char *diff = nyx_snapshot_verify();

        if (diff) {
            nyx_abort(s, "verify_restore: device state differs from the "
                      "snapshot's in section%s", diff);
        }
    }
    nyx_start_clock(s);
}

/* Main thread, VM stopped. */
static void nyx_bh(void *opaque)
{
    NyxState *s = opaque;
    NyxRequest request = s->request;

    s->request = NYX_REQ_NONE;
    if (request == NYX_REQ_NONE) {
        return;
    }
    /*
     * A guest asking for a shutdown in a loop gets one more request in
     * while the main loop stops the VM for the first. That one stops the VM
     * again right after vm_start(), which is not the new execution's doing:
     * it just carries on.
     */
    if (request != NYX_REQ_GUEST_STOP || !s->stale_shutdown ||
        !runstate_check(RUN_STATE_SHUTDOWN)) {
        nyx_next_exec(s, request);
    }
    if (runstate_needs_reset()) {
        /* There is no transition from these states to running. */
        runstate_set(RUN_STATE_PAUSED);
    }
    s->stale_shutdown = qemu_shutdown_requested_get() != SHUTDOWN_CAUSE_NONE;
    vm_start();
}

/*
 * vCPU thread, BQL held, the "out" of the hypercall completed: KVM has the
 * state a vm_stop() would find there.
 *
 * What nyx_bh() does, without the vm_stop() and the vm_start() around it.
 * Device and clock code still sees the stop and the start it relies on (the
 * virtual clock frozen for the "timer" section, kvmclock and PIT read from
 * KVM, then written back from what was loaded), through the calls of
 * do_vm_stop() and vm_prepare_start(), in their order. Left out:
 *  - pause_all_vcpus() and resume_all_vcpus(): the only vCPU is right here,
 *    and the BQL, held from the stop to the start, keeps the timers of the
 *    virtual clock from running in between;
 *  - bdrv_flush_all(): a restore does not read the disk images;
 *  - the QMP STOP and RESUME events of every execution.
 */
static void nyx_restore_on_vcpu(CPUState *cpu, run_on_cpu_data data)
{
    NyxState *s = data.host_ptr;

    if (cpu_is_stopped(cpu)) {
        /*
         * The main thread is stopping the VM (guest shutdown, monitor) and
         * waits for this vCPU, the BQL released: have nyx_bh() serve the
         * request once the VM is stopped.
         */
        nyx_request(s, NYX_REQ_RESTORE);
        return;
    }
    /* Served here: nyx_vm_state_change() is to take this stop for another's. */
    s->request = NYX_REQ_NONE;

    runstate_set(RUN_STATE_PAUSED);
    cpu_disable_ticks();
    vm_state_notify(false, RUN_STATE_PAUSED);
    bdrv_drain_all();

    nyx_next_exec(s, NYX_REQ_RESTORE);
    /* As in nyx_bh(): the main loop may not have served that request yet. */
    s->stale_shutdown = qemu_shutdown_requested_get() != SHUTDOWN_CAUSE_NONE;

    cpu_enable_ticks();
    runstate_set(RUN_STATE_RUNNING);
    vm_state_notify(true, RUN_STATE_RUNNING);
}

static void nyx_vm_state_change(void *opaque, bool running, RunState state)
{
    NyxState *s = opaque;

    if (running) {
        return;
    }
    if (s->request == NYX_REQ_NONE) {
        if (state != RUN_STATE_SHUTDOWN && state != RUN_STATE_GUEST_PANICKED &&
            state != RUN_STATE_INTERNAL_ERROR) {
            return; /* somebody else's stop, e.g. the monitor */
        }
        s->request = NYX_REQ_GUEST_STOP;
    }
    qemu_bh_schedule(s->bh);
}

/* Main thread, vCPUs paused; the run state changes once this returns. */
static void nyx_suspend(Notifier *notifier, void *data)
{
    NyxState *s = container_of(notifier, NyxState, suspend_notifier);

    if (s->request == NYX_REQ_NONE) {
        s->request = NYX_REQ_GUEST_STOP;
    }
    qemu_bh_schedule(s->bh);
}

static void nyx_timeout(void *opaque)
{
    NyxState *s = opaque;

    /* Too late if the end of this execution is already being served. */
    if (s->request != NYX_REQ_NONE) {
        return;
    }
    if (runstate_is_running()) {
        nyx_request(s, NYX_REQ_TIMEOUT);
    } else {
        /*
         * Stopped by something the device does not handle (monitor, debugger,
         * I/O error): the frontend waits for a result all the same.
         */
        s->request = NYX_REQ_TIMEOUT;
        qemu_bh_schedule(s->bh);
    }
}

/* Hypercalls */

static void nyx_pre_fuzz_only(NyxState *s, const char *name)
{
    if (s->fuzzing) {
        nyx_abort(s, "hypercall %s is not allowed during fuzzing", name);
    }
}

/*
 * Every execution starts with the guest clocks of the root snapshot, so the
 * guest's periodic timer interrupt comes at the same point of each of them:
 * inside the traced part or not, as the snapshot happened to fall between
 * two ticks. Stop for the snapshot when the pending timer is due: it then
 * fires as the guest resumes, and the next one a whole period later.
 */
static void nyx_wait_for_guest_timer(CPUState *cpu)
{
    CPUX86State *env = cpu_env(cpu);
    uint64_t ticks = env->tsc_deadline - env->tsc;

    /*
     * shortcut: only a LAPIC timer in TSC deadline mode, due within 10 ms
     * (a tick at HZ >= 100), is waited for; any other guest timer keeps its
     * chance phase.
     */
    if (env->tsc_khz > 0 && ticks < 10 * env->tsc_khz) {
        g_usleep(ticks * 1000 / env->tsc_khz);
    }
}

/* Returns true if the guest goes straight on to the next execution. */
static bool nyx_next_payload(NyxState *s, CPUState *cpu)
{
    if (s->init_state) {
        s->aux->result.state = NYX_STATE_LOADER;
        nyx_sync(s);
        return false;
    }
    if (s->fuzzing) {
        /* Reached only when the last execution ended without a restore. */
        nyx_sync(s);
        nyx_load_payload(s, cpu);
        nyx_start_clock(s);
        return true;
    }

    if (!s->agent_config_done) {
        nyx_abort(s, "SET_AGENT_CONFIG was not called");
    }
    if (!s->payload_vaddr) {
        nyx_abort(s, "GET_PAYLOAD was not called");
    }
    /* libxdc refuses to start without one. */
    if (!memchr(s->ip_filter_set, true, sizeof(s->ip_filter_set))) {
        nyx_abort(s, "no PT IP range: use RANGE_SUBMIT or the ipN_a/ipN_b "
                  "properties");
    }
    /* Nothing slow from here to the stop: the PT session starts after it. */
    nyx_wait_for_guest_timer(cpu);
    nyx_request(s, NYX_REQ_SNAPSHOT);
    return false;
}

static void nyx_release(NyxState *s, CPUState *cpu, uint64_t starved)
{
    if (s->init_state) {
        s->init_state = false;
        return;
    }
    if (!s->in_exec) {
        return; /* warm-up round before the snapshot, or a repeated RELEASE */
    }
    nyx_end_exec(s, cpu, starved ? NYX_RC_STARVED : NYX_RC_SUCCESS);
    if (s->reload_mode) {
        nyx_request_restore(s, cpu);
    }
}

static void nyx_panic(NyxState *s, CPUState *cpu, uint64_t arg)
{
    g_autofree char *reason = NULL;

    if (arg & (1ULL << 63)) {
        /* Signal number in bits 47-50, faulting address below. */
        reason = g_strdup_printf("PANIC IN USER MODE (SIG: %d\tat 0x%" PRIx64
                                 ")\n", (int)extract64(arg, 47, 4),
                                 extract64(arg, 0, 47));
    } else {
        reason = g_strdup(arg == 0 ? "PANIC IN KERNEL MODE!\n" :
                          arg == 1 ? "PANIC IN USER MODE!\n" : "???\n");
    }
    nyx_crash(s, cpu, NYX_RC_CRASH, reason, strlen(reason));
}

static void nyx_get_host_config(NyxState *s, CPUState *cpu, uint64_t arg)
{
    NyxHostConfig cfg = {
        .magic = NYX_HOST_MAGIC,
        .version = NYX_HOST_VERSION,
        .bitmap_size = s->bitmap_size,
        .ijon_bitmap_size = NYX_IJON_SIZE,
        .payload_buffer_size = s->input_buffer_size,
        .worker_id = s->worker_id,
    };

    nyx_pre_fuzz_only(s, "GET_HOST_CONFIG");
    nyx_guest_rw(s, cpu, arg, &cfg, sizeof(cfg), true, "GET_HOST_CONFIG");
    s->host_config_done = true;
}

static void nyx_set_agent_config(NyxState *s, CPUState *cpu, uint64_t arg)
{
    NyxAgentConfig cfg;

    nyx_pre_fuzz_only(s, "SET_AGENT_CONFIG");
    if (s->agent_config_done) {
        nyx_abort(s, "SET_AGENT_CONFIG called twice");
    }
    nyx_guest_rw(s, cpu, arg, &cfg, sizeof(cfg), false, "SET_AGENT_CONFIG");
    if (cfg.magic != NYX_AGENT_MAGIC || cfg.version != NYX_AGENT_VERSION) {
        nyx_abort(s, "agent magic/version mismatch, agent outdated? "
                  "(%x/%x != %x/%x)", cfg.magic, cfg.version, NYX_AGENT_MAGIC,
                  NYX_AGENT_VERSION);
    }
    if (cfg.tracing || cfg.ijon_tracing || cfg.input_buffer_size) {
        nyx_abort(s, "unsupported agent configuration (agent_tracing=%u "
                  "agent_ijon_tracing=%u input_buffer_size=%u)", cfg.tracing,
                  cfg.ijon_tracing, cfg.input_buffer_size);
    }
    s->aux->caps.agent_input_buffer_size = s->input_buffer_size;
    s->agent_config_done = true;
}

static void nyx_range_submit(NyxState *s, CPUState *cpu, uint64_t arg)
{
    uint64_t range[3]; /* start, end, filter */

    nyx_pre_fuzz_only(s, "RANGE_SUBMIT");
    nyx_guest_rw(s, cpu, arg, range, sizeof(range), false, "RANGE_SUBMIT");
    if (range[2] >= NYX_AGENT_IP_FILTERS || !range[0] || range[0] >= range[1]) {
        warn_report("nyx: ignoring invalid IP range %" PRIu64 ": 0x%" PRIx64
                    "-0x%" PRIx64, range[2], range[0], range[1]);
    } else if (s->ip_filter_set[range[2]]) {
        warn_report("nyx: ignoring IP range %" PRIu64 ": already configured",
                    range[2]);
    } else {
        nyx_pt_set_ip_filter(range[2], range[0], range[1]);
        s->ip_filter_set[range[2]] = true;
    }
}

static void nyx_dump_file(NyxState *s, CPUState *cpu, uint64_t arg)
{
    NyxDumpFile req;
    char name[256] = "";
    uint8_t page[NYX_PAGE_SIZE];
    g_autofree char *base = NULL;
    g_autofree char *path = NULL;
    uint64_t pos, n;
    int fd;

    if (cpu_memory_rw_debug(cpu, arg, &req, sizeof(req), false) ||
        (req.name_ptr &&
         nyx_guest_string(cpu, req.name_ptr, name, sizeof(name) - 1) < 0)) {
        error_report("nyx: DUMP_FILE: cannot read the request at 0x%" PRIx64,
                     arg);
        return;
    }

    /* The agent only gets to name a file inside <workdir>/dump. */
    base = g_path_get_basename(name[0] ? name : "tmp.XXXXXX");
    path = g_build_filename(s->workdir, "dump", base, NULL);
    if (strstr(base, "XXXXXX")) {
        fd = g_mkstemp(path);
    } else {
        fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW |
                  (req.append ? O_APPEND : O_TRUNC), 0644);
    }
    if (fd < 0) {
        error_report("nyx: DUMP_FILE: %s: %s", path, strerror(errno));
        return;
    }
    for (pos = 0; pos < req.bytes; pos += n) {
        n = MIN(req.bytes - pos, sizeof(page));
        if (cpu_memory_rw_debug(cpu, req.data_ptr + pos, page, n, false) ||
            qemu_write_full(fd, page, n) != n) {
            error_report("nyx: DUMP_FILE: %s: gave up after %" PRIu64 " bytes",
                         path, pos);
            break;
        }
    }
    close(fd);
}

/*
 * Next chunk of a sharedir file, at most a page. Returns 0 at the end of the
 * file, which also rewinds it, and -1 if the agent may not have the file.
 */
static ssize_t nyx_sharedir_read(NyxState *s, const char *name, uint8_t *page)
{
    FILE *f;
    size_t n;

    if (!s->sharedir) {
        error_report("nyx: agent requests file <%s> but there is no sharedir",
                     name);
        return -1;
    }
    f = g_hash_table_lookup(s->shared_files, name);
    if (!f) {
        g_autofree char *path = g_build_filename(s->sharedir, name, NULL);
        struct stat st;

        /* Keep the agent inside the sharedir; links out of it are allowed. */
        if (name[0] == '/' || g_str_has_prefix(name, "../") ||
            strstr(name, "/../") || stat(path, &st) || !S_ISREG(st.st_mode)) {
            error_report("nyx: no such file in sharedir: %s", name);
            return -1;
        }
        f = fopen(path, "r");
        if (!f) {
            error_report("nyx: %s: %s", path, strerror(errno));
            return -1;
        }
        g_hash_table_insert(s->shared_files, g_strdup(name), f);
    }
    n = fread(page, 1, NYX_PAGE_SIZE, f);
    if (!n) {
        rewind(f);
    }
    return n;
}

/* Returns the number of bytes delivered, or UINT64_MAX. */
static uint64_t nyx_req_stream_data_bulk(NyxState *s, CPUState *cpu,
                                         uint64_t arg)
{
    NyxReqDataBulk req;
    uint8_t page[NYX_PAGE_SIZE];
    uint64_t total = 0;
    uint64_t i;

    nyx_pre_fuzz_only(s, "REQ_STREAM_DATA_BULK");
    if (arg & (NYX_PAGE_SIZE - 1)) {
        error_report("nyx: REQ_STREAM_DATA_BULK: address is not page aligned");
        return UINT64_MAX;
    }
    nyx_guest_rw(s, cpu, arg, &req, sizeof(req), false, "REQ_STREAM_DATA_BULK");
    req.name[sizeof(req.name) - 1] = 0;
    if (req.num_addrs > ARRAY_SIZE(req.addrs)) {
        nyx_abort(s, "REQ_STREAM_DATA_BULK: %" PRIu64 " addresses, at most %zu "
                  "fit", (uint64_t)req.num_addrs, ARRAY_SIZE(req.addrs));
    }
    for (i = 0; i < req.num_addrs; i++) {
        ssize_t n = nyx_sharedir_read(s, req.name, page);

        if (n < 0) {
            return UINT64_MAX;
        }
        if (n == 0) {
            break;
        }
        nyx_guest_rw(s, cpu, req.addrs[i], page, n, true,
                     "REQ_STREAM_DATA_BULK");
        total += n;
    }
    return total;
}

static void nyx_hypercall(NyxState *s, CPUState *cpu, uint64_t id, uint64_t arg)
{
    CPUX86State *env = cpu_env(cpu);
    char msg[sizeof_field(NyxAuxMisc, data)];
    size_t len;

    switch (id) {
    case NYX_HC_ACQUIRE:
        nyx_acquire(s);
        break;
    case NYX_HC_GET_PAYLOAD:
        nyx_pre_fuzz_only(s, "GET_PAYLOAD");
        if (!s->host_config_done) {
            nyx_abort(s, "GET_HOST_CONFIG was not called");
        }
        if (!arg || (arg & (NYX_PAGE_SIZE - 1))) {
            nyx_abort(s, "payload buffer at 0x%" PRIx64 " is not page aligned",
                      arg);
        }
        s->payload_vaddr = arg;
        s->parent_cr3 = env->cr[3] & ~0xfffULL;
        break;
    case NYX_HC_RELEASE:
        nyx_release(s, cpu, arg);
        break;
    case NYX_HC_SUBMIT_CR3:
        nyx_submit_cr3(s, cpu, arg);
        break;
    case NYX_HC_PANIC:
        nyx_panic(s, cpu, arg);
        break;
    case NYX_HC_PANIC_EXTENDED:
        len = nyx_guest_message(cpu, arg, msg);
        nyx_crash(s, cpu, NYX_RC_CRASH, msg, len);
        break;
    case NYX_HC_KASAN:
        nyx_crash(s, cpu, NYX_RC_SANITIZER, "KASAN\n", strlen("KASAN\n"));
        break;
    case NYX_HC_LOCK:
        nyx_pre_fuzz_only(s, "LOCK");
        info_report("nyx: LOCK: pre-image snapshots are not supported, ignored");
        break;
    case NYX_HC_NEXT_PAYLOAD:
        nyx_next_payload(s, cpu);
        break;
    case NYX_HC_USER_FAST_ACQUIRE:
        if (nyx_next_payload(s, cpu)) {
            nyx_submit_cr3(s, cpu, arg);
            nyx_acquire(s);
        } else if (s->request == NYX_REQ_SNAPSHOT) {
            /* After the snapshot and every restore, nyx_next_exec() does. */
            s->fast_acquire = true;
            s->fast_acquire_arg = arg;
        }
        break;
    case NYX_HC_PRINTF:
        len = nyx_guest_message(cpu, arg, msg);
        nyx_set_misc(s, NYX_RC_HPRINTF, msg, len);
        nyx_sync(s);
        break;
    case NYX_HC_USER_ABORT:
        /* The frontend ends the session on this; the guest may carry on. */
        len = nyx_guest_message(cpu, arg, msg);
        nyx_set_misc(s, NYX_RC_ABORTED, msg, len);
        nyx_sync(s);
        break;
    case NYX_HC_USER_SUBMIT_MODE:
        /* Nothing to set up: the decoder follows the mode from the trace. */
        nyx_pre_fuzz_only(s, "USER_SUBMIT_MODE");
        if (arg != NYX_MODE_64 && arg != NYX_MODE_32) {
            nyx_abort(s, "USER_SUBMIT_MODE %" PRIu64 " is not supported", arg);
        }
        break;
    case NYX_HC_RANGE_SUBMIT:
        nyx_range_submit(s, cpu, arg);
        break;
    case NYX_HC_GET_HOST_CONFIG:
        nyx_get_host_config(s, cpu, arg);
        break;
    case NYX_HC_SET_AGENT_CONFIG:
        nyx_set_agent_config(s, cpu, arg);
        break;
    case NYX_HC_DUMP_FILE:
        nyx_dump_file(s, cpu, arg);
        break;
    case NYX_HC_REQ_STREAM_DATA_BULK:
        env->regs[R_EAX] = nyx_req_stream_data_bulk(s, cpu, arg);
        break;
    default:
        nyx_abort(s, "unsupported hypercall %" PRIu64 " (argument 0x%" PRIx64
                  ")", id, arg);
    }
}

/* vCPU thread, BQL held by the memory core. */
static void nyx_io_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    NyxState *s = opaque;
    CPUState *cpu = current_cpu;
    struct kvm_regs regs;

    if (val != NYX_HYPERCALL_MAGIC || !cpu) {
        return;
    }
    /*
     * The timeout fired while this vCPU waited for the BQL: the execution is
     * over and the restore undoes whatever this hypercall would have done.
     */
    if (s->request != NYX_REQ_NONE) {
        return;
    }
    if (kvm_vcpu_ioctl(cpu, KVM_GET_REGS, &regs) < 0) {
        nyx_abort(s, "cannot read the registers of the hypercall");
    }
    /*
     * The two hypercalls of every execution need no other vCPU state, which
     * cpu_synchronize_state() reads whole and the next KVM_RUN writes back.
     */
    if (regs.rbx != NYX_HC_ACQUIRE && regs.rbx != NYX_HC_RELEASE) {
        cpu_synchronize_state(cpu);
    }
    nyx_hypercall(s, cpu, regs.rbx, regs.rcx);
}

static uint64_t nyx_io_read(void *opaque, hwaddr addr, unsigned size)
{
    return UINT32_MAX;
}

static const MemoryRegionOps nyx_io_ops = {
    .read = nyx_io_read,
    .write = nyx_io_write,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
    .endianness = DEVICE_LITTLE_ENDIAN,
};

/* Device setup */

/* Map @size bytes of <workdir>/<name>_<worker_id>, shared with the frontend. */
static void *nyx_map_shm(NyxState *s, const char *name, size_t size,
                         bool create, Error **errp)
{
    g_autofree char *path = g_strdup_printf("%s/%s_%u", s->workdir, name,
                                            s->worker_id);
    int fd = open(path, O_RDWR | O_CLOEXEC | (create ? O_CREAT : 0), 0644);
    void *ptr = MAP_FAILED;

    if (fd >= 0 && ftruncate(fd, size) == 0) {
        ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    }
    if (ptr == MAP_FAILED) {
        error_setg_errno(errp, errno, "cannot map %s", path);
        ptr = NULL;
    }
    if (fd >= 0) {
        close(fd);
    }
    return ptr;
}

static bool nyx_workdir_setup(NyxState *s, Error **errp)
{
    g_autofree char *dump = g_build_filename(s->workdir, "dump", NULL);

    if (mkdir(dump, 0755) < 0 && errno != EEXIST) {
        error_setg_errno(errp, errno, "cannot create %s", dump);
        return false;
    }

    s->payload = nyx_map_shm(s, "payload", s->input_buffer_size, false, errp);
    if (!s->payload) {
        return false;
    }
    s->pt.bitmap = nyx_map_shm(s, "bitmap", s->bitmap_size, false, errp);
    if (!s->pt.bitmap) {
        return false;
    }
    s->aux = nyx_map_shm(s, "aux_buffer", sizeof(*s->aux), true, errp);
    if (!s->aux) {
        return false;
    }
    memset(s->aux, 0, sizeof(*s->aux));
    s->aux->header.version = NYX_AUX_VERSION;
    s->aux->header.hash = NYX_AUX_HASH;
    s->aux->header.magic = NYX_AUX_MAGIC;
    return true;
}

static void nyx_realize(DeviceState *dev, Error **errp)
{
    NyxState *s = NYX(dev);
    const char *mode = s->pt_cr3_filter_mode;
    g_autofree char *backdoor = NULL;
    uint64_t ip[NYX_IP_FILTERS][2] = {};
    bool ambiguous = false;
    int i;

    if (!qemu_chr_fe_backend_connected(&s->chr)) {
        error_setg(errp, "property 'chardev' is required");
        return;
    }
    if (!s->workdir || s->worker_id == NYX_NO_WORKER) {
        error_setg(errp, "properties 'workdir' and 'worker_id' are required");
        return;
    }
    if (!s->bitmap_size) {
        error_setg(errp, "bitmap_size must not be 0");
        return;
    }
    if (!s->input_buffer_size || s->input_buffer_size % NYX_PAGE_SIZE) {
        error_setg(errp, "input_buffer_size must be a multiple of 4096");
        return;
    }
    if (mode && strcmp(mode, "hw") && strcmp(mode, "sw")) {
        error_setg(errp, "pt_cr3_filter_mode must be 'hw' or 'sw'");
        return;
    }
    for (i = 0; i < NYX_IP_FILTERS; i++) {
        if (s->ip_filter[i][0] && s->ip_filter[i][1] &&
            (qemu_strtou64(s->ip_filter[i][0], NULL, 16, &ip[i][0]) ||
             qemu_strtou64(s->ip_filter[i][1], NULL, 16, &ip[i][1]))) {
            error_setg(errp, "ip%d_a and ip%d_b must be hexadecimal", i, i);
            return;
        }
    }

    if (!kvm_enabled()) {
        error_setg(errp, "KVM is required");
        return;
    }
    if (!first_cpu || CPU_NEXT(first_cpu)) {
        error_setg(errp, "exactly one vCPU is supported");
        return;
    }
    object_resolve_path_type("", TYPE_NYX, &ambiguous);
    if (ambiguous) {
        error_setg(errp, "only one nyx device is supported");
        return;
    }
    if (object_resolve_path_type("", TYPE_VMPORT, NULL)) {
        error_setg(errp, "I/O port 0x%x belongs to the vmport device, "
                   "use -machine vmport=off", NYX_PORT);
        return;
    }
    /* Without it KVM does not let ring 3 reach the port. */
    if (!g_file_get_contents("/sys/module/kvm/parameters/enable_vmware_backdoor",
                             &backdoor, NULL, NULL) || backdoor[0] == 'N') {
        error_setg(errp, "the kvm module must be loaded with "
                   "enable_vmware_backdoor=y");
        return;
    }

    if (!nyx_workdir_setup(s, errp)) {
        return;
    }
    if (s->sharedir && !g_file_test(s->sharedir, G_FILE_TEST_IS_DIR)) {
        warn_report("nyx: sharedir %s is not a directory, ignored", s->sharedir);
        g_clear_pointer(&s->sharedir, g_free);
    }
    s->shared_files = g_hash_table_new_full(g_str_hash, g_str_equal, g_free,
                                            NULL);
    s->init_state = true;
    s->reload_mode = true;

    s->pt.workdir = s->workdir;
    s->pt.worker_id = s->worker_id;
    s->pt.bitmap_size = s->bitmap_size;
    s->pt.cr3_filter_mode = mode;
    s->pt.dump_pt_trace = s->dump_pt_trace;
    if (s->edge_cb_trace) {
        /* The file QEMU-Nyx writes; the frontend creates the directory. */
        s->pt.edge_trace_path = g_strdup_printf(
            "%s/redqueen_workdir_%u/pt_trace_results.txt", s->workdir,
            s->worker_id);
    }
    if (!nyx_pt_init(&s->pt, errp)) {
        return;
    }
    for (i = 0; i < NYX_IP_FILTERS; i++) {
        if (ip[i][0] < ip[i][1]) {
            nyx_pt_set_ip_filter(i, ip[i][0], ip[i][1]);
            s->ip_filter_set[i] = true;
        }
    }

    s->bh = qemu_bh_new(nyx_bh, s);
    s->timer = timer_new_us(QEMU_CLOCK_REALTIME, nyx_timeout, s);
    qemu_add_vm_change_state_handler(nyx_vm_state_change, s);
    s->suspend_notifier.notify = nyx_suspend;
    qemu_register_suspend_notifier(&s->suspend_notifier);
    /* Guest reset, shutdown and panic end as a VM stop. */
    reboot_action = REBOOT_ACTION_SHUTDOWN;
    shutdown_action = SHUTDOWN_ACTION_PAUSE;
    panic_action = PANIC_ACTION_PAUSE;

    memory_region_init_io(&s->io, OBJECT(s), &nyx_io_ops, s, "nyx", 4);
    isa_register_ioport(ISA_DEVICE(dev), &s->io, NYX_PORT);
}

static const Property nyx_properties[] = {
    DEFINE_PROP_CHR("chardev", NyxState, chr),
    DEFINE_PROP_STRING("workdir", NyxState, workdir),
    DEFINE_PROP_UINT32("worker_id", NyxState, worker_id, NYX_NO_WORKER),
    DEFINE_PROP_UINT32("bitmap_size", NyxState, bitmap_size, 0x10000),
    DEFINE_PROP_UINT32("input_buffer_size", NyxState, input_buffer_size,
                       0x10000),
    DEFINE_PROP_STRING("sharedir", NyxState, sharedir),
    /* Hexadecimal; PT IP filter n is set if ipn_a < ipn_b. */
    DEFINE_PROP_STRING("ip0_a", NyxState, ip_filter[0][0]),
    DEFINE_PROP_STRING("ip0_b", NyxState, ip_filter[0][1]),
    DEFINE_PROP_STRING("ip1_a", NyxState, ip_filter[1][0]),
    DEFINE_PROP_STRING("ip1_b", NyxState, ip_filter[1][1]),
    DEFINE_PROP_STRING("ip2_a", NyxState, ip_filter[2][0]),
    DEFINE_PROP_STRING("ip2_b", NyxState, ip_filter[2][1]),
    DEFINE_PROP_STRING("ip3_a", NyxState, ip_filter[3][0]),
    DEFINE_PROP_STRING("ip3_b", NyxState, ip_filter[3][1]),
    DEFINE_PROP_BOOL("dump_pt_trace", NyxState, dump_pt_trace, false),
    DEFINE_PROP_BOOL("edge_cb_trace", NyxState, edge_cb_trace, false),
    /* Diagnostic: check after every restore that it left nothing behind. */
    DEFINE_PROP_BOOL("verify_restore", NyxState, verify_restore, false),
    DEFINE_PROP_STRING("pt_cr3_filter_mode", NyxState, pt_cr3_filter_mode),
};

static void nyx_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = nyx_realize;
    dc->desc = "Nyx fuzzing interface";
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
    device_class_set_props(dc, nyx_properties);
}

static const TypeInfo nyx_info = {
    .name          = TYPE_NYX,
    .parent        = TYPE_ISA_DEVICE,
    .instance_size = sizeof(NyxState),
    .class_init    = nyx_class_init,
};

static void nyx_register_types(void)
{
    type_register_static(&nyx_info);
}

type_init(nyx_register_types)
