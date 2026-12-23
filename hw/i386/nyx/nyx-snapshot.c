/*
 * Nyx root snapshot: one in-memory copy of guest RAM and device state, put
 * back with the migration dirty log and the vmstate loader.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/units.h"
#include "qapi/error.h"
#include "exec/ramlist.h"
#include "exec/target_page.h"
#include "hw/boards.h"
#include "io/channel-buffer.h"
#include "migration/blocker.h"
#include "migration/global_state.h"
#include "migration/migration.h"
#include "migration/qemu-file.h"
#include "migration/savevm.h"
#include "system/cpus.h"
#include "system/kvm.h"
#include "system/memory.h"
#include "system/ramblock.h"
#include "system/reset.h"
#include "system/runstate.h"
#include "cpu.h"
#include "nyx.h"

typedef struct NyxRamCopy {
    RAMBlock *rb;
    ram_addr_t len;
    uint8_t *data;
} NyxRamCopy;

static GArray *nyx_ram;         /* NyxRamCopy, in ram_list order */
static uint8_t *nyx_dev_state;  /* qemu_save_device_state() stream */
static size_t nyx_dev_state_len;
/* The guest's struct pvclock_wall_clock (version, sec, nsec) at the snapshot */
static uint8_t nyx_wall_clock[12];
static Error *nyx_migration_blocker;

static void nyx_device_save(void)
{
    QIOChannelBuffer *bioc = qio_channel_buffer_new(64 * KiB);
    QEMUFile *f = qemu_file_new_output(QIO_CHANNEL(bioc));
    int ret;

    /* The "globalstate" section only loads back with a run state stored. */
    global_state_store();

    ret = qemu_save_device_state(f);
    if (ret == 0) {
        ret = qemu_fflush(f);
    }
    if (ret < 0) {
        error_report("nyx: saving device state failed: %s", strerror(-ret));
        exit(1);
    }

    nyx_dev_state_len = bioc->usage;
    nyx_dev_state = g_memdup2(bioc->data, bioc->usage);
    qemu_fclose(f);
    object_unref(OBJECT(bioc));
}

static void nyx_device_load(void)
{
    QIOChannelBuffer *bioc = qio_channel_buffer_new(nyx_dev_state_len);
    QEMUFile *f;
    Error *err = NULL;

    /* qemu_fclose() frees the channel's buffer, so load from a copy. */
    qio_channel_write_all(QIO_CHANNEL(bioc), (char *)nyx_dev_state,
                          nyx_dev_state_len, &error_abort);
    qio_channel_io_seek(QIO_CHANNEL(bioc), 0, SEEK_SET, &error_abort);
    f = qemu_file_new_input(QIO_CHANNEL(bioc));
    object_unref(OBJECT(bioc));

    /* Written by qemu_save_device_state(), not read by the load side. */
    if (qemu_get_be32(f) != QEMU_VM_FILE_MAGIC ||
        qemu_get_be32(f) != QEMU_VM_FILE_VERSION) {
        error_report("nyx: device state has no migration stream header");
        exit(1);
    }

    if (qemu_loadvm_state_main(f, migration_incoming_get_current(),
                               &err) < 0) {
        error_reportf_err(err, "nyx: loading device state failed: ");
        exit(1);
    }
    qemu_fclose(f);
}

/*
 * Write a TSC far from env->tsc to KVM. KVM takes a TSC within one second of
 * where the previously written one would be by now as a retry of that write
 * and keeps the old offset: env->tsc, the same in every restore, only takes
 * effect after a far-off value.
 */
static void nyx_tsc_unsettle(CPUState *cpu, run_on_cpu_data unused)
{
    struct {
        struct kvm_msrs info;
        struct kvm_msr_entry entry;
    } msr = {
        .info.nmsrs = 1,
        .entry = {
            .index = MSR_IA32_TSC,
            .data = X86_CPU(cpu)->env.tsc ^ (1ULL << 62),
        },
    };

    if (kvm_vcpu_ioctl(cpu, KVM_SET_MSRS, &msr) != 1) {
        error_report("nyx: writing the TSC of vCPU %d failed", cpu->cpu_index);
        exit(1);
    }
}

/*
 * Copy the pages dirtied since the last call back from the root copy. The
 * copy goes through the host mapping, which neither QEMU nor KVM logs.
 *
 * The walk is over the set bits of the global dirty bitmap, as migration's
 * physical_memory_sync_dirty_bitmap() does it: a DirtyBitmapSnapshot only
 * answers page by page, which costs more than the copies when few are dirty.
 *
 * A reset is not logged either where it rewrites the fw_cfg blob ROMs (ACPI
 * tables) in rom_reset(): after one, @roms copies every ROM block back whole.
 */
static uint32_t nyx_ram_restore(bool roms)
{
    DirtyMemoryBlocks *dirty;
    uint32_t pages = 0;
    unsigned i = 0;
    RAMBlock *rb;

    RCU_READ_LOCK_GUARD();

    /* The KVM log (bitmap or dirty ring) of every block, in one go. */
    memory_global_dirty_log_sync(false);
    dirty = qatomic_rcu_read(&ram_list.dirty_memory[DIRTY_MEMORY_MIGRATION]);

    RAMBLOCK_FOREACH(rb) {
        NyxRamCopy *c;
        uint8_t *host = qemu_ram_get_host_addr(rb);
        unsigned long page, end;
        bool any = false;

        if (!qemu_ram_is_migratable(rb)) {
            continue;
        }
        c = i < nyx_ram->len ? &g_array_index(nyx_ram, NyxRamCopy, i) : NULL;
        if (!c || c->rb != rb || c->len != qemu_ram_get_used_length(rb)) {
            error_report("nyx: RAM block %s changed since the root snapshot",
                         qemu_ram_get_idstr(rb));
            exit(1);
        }
        i++;

        page = rb->offset >> TARGET_PAGE_BITS;
        end = page + (c->len >> TARGET_PAGE_BITS);
        while (page < end) {
            unsigned long *map = dirty->blocks[page / DIRTY_MEMORY_BLOCK_SIZE];
            unsigned long ofs = page % DIRTY_MEMORY_BLOCK_SIZE;
            unsigned long last = MIN(ofs + (end - page),
                                     DIRTY_MEMORY_BLOCK_SIZE);

            for (unsigned long bit = find_next_bit(map, last, ofs);
                 bit < last; bit = find_next_bit(map, last, bit + 1)) {
                ram_addr_t off = ((page - ofs + bit) << TARGET_PAGE_BITS) -
                                 rb->offset;

                memcpy(host + off, c->data + off, TARGET_PAGE_SIZE);
                pages++;
            }
            any |= bitmap_test_and_clear_atomic(map, ofs, last - ofs);
            page += last - ofs;
        }
        if (any) {
            /* KVM logs a page again once its bit is cleared there too. */
            memory_region_clear_dirty_bitmap(rb->mr, 0, c->len);
        }
        if (roms && memory_region_is_rom(rb->mr)) {
            memcpy(host, c->data, c->len);
        }
    }
    if (i != nyx_ram->len) {
        error_report("nyx: RAM block removed since the root snapshot");
        exit(1);
    }
    return pages;
}

void nyx_snapshot_create(void)
{
    RAMBlock *rb;

    assert(!nyx_ram && !runstate_is_running());

    /* Migration and savevm would take over the dirty log used here. */
    error_setg(&nyx_migration_blocker,
               "The Nyx root snapshot owns the migration dirty log");
    migrate_add_blocker(&nyx_migration_blocker, &error_fatal);

    /* Devices first: the RAM copy then includes what their pre_save wrote. */
    nyx_device_save();

    /*
     * Migratable blocks are what migration treats as guest-visible RAM (RAM,
     * ROMs, VGA memory) and the only ones the global dirty log covers.
     */
    nyx_ram = g_array_new(false, false, sizeof(NyxRamCopy));
    WITH_RCU_READ_LOCK_GUARD() {
        RAMBLOCK_FOREACH(rb) {
            NyxRamCopy c = { .rb = rb, .len = qemu_ram_get_used_length(rb) };

            if (!qemu_ram_is_migratable(rb)) {
                continue;
            }
            c.data = g_memdup2(qemu_ram_get_host_addr(rb), c.len);
            g_array_append_val(nyx_ram, c);
        }
    }

    /*
     * GLOBAL_DIRTY_MIGRATION only switches logging on; GLOBAL_DIRTY_DIRTY_RATE
     * adds accounting to every sync and GLOBAL_DIRTY_LIMIT is the vCPU
     * throttle's.
     */
    memory_global_dirty_log_start(GLOBAL_DIRTY_MIGRATION, &error_fatal);

    /* Every page starts out dirty: drop that so restores see changes only. */
    for (unsigned i = 0; i < nyx_ram->len; i++) {
        NyxRamCopy *c = &g_array_index(nyx_ram, NyxRamCopy, i);

        g_free(memory_region_snapshot_and_clear_dirty(c->rb->mr, 0, c->len,
                                                      DIRTY_MEMORY_MIGRATION));
    }

    cpu_physical_memory_read(X86_CPU(first_cpu)->env.wall_clock_msr,
                             nyx_wall_clock, sizeof(nyx_wall_clock));
}

uint32_t nyx_snapshot_restore(void)
{
    MachineClass *mc = MACHINE_GET_CLASS(current_machine);
    uint32_t pages;

    assert(nyx_ram && !runstate_is_running());

    /*
     * Reset, RAM, devices, as load_snapshot() does. The stream leaves out
     * vmstate subsections that were not needed at save time, so only a reset
     * returns that state (pending exceptions, optional MSRs, device FIFOs) to
     * what the snapshot had. RAM goes before the devices because post_load
     * handlers and KVM may read guest memory.
     *
     * The machine's reset only, not qemu_system_reset(): that one also reads
     * the vCPU state from KVM first and writes the reset state to it after,
     * both replaced by the load. Nothing is to read KVM's state back over
     * what the reset and the load set: nyx_snapshot_resume() writes it.
     *
     * The reset unmaps what the load maps again (PCI BARs, PAM). In one
     * transaction the two cancel out and KVM keeps its memory slots:
     * replacing them takes most of the time and makes KVM report many more
     * pages dirty afterwards. Guest memory accessed through an AddressSpace
     * in between has the layout the VM stopped with.
     */
    cpu_synchronize_all_pre_loadvm();
    memory_region_transaction_begin();
    if (mc->reset) {
        mc->reset(current_machine, RESET_TYPE_SNAPSHOT_LOAD);
    } else {
        qemu_devices_reset(RESET_TYPE_SNAPSHOT_LOAD);
    }
    pages = nyx_ram_restore(true);
    nyx_device_load();
    memory_region_transaction_commit();

    return pages;
}

void nyx_snapshot_resume(void)
{
    uint64_t wall_clock = X86_CPU(first_cpu)->env.wall_clock_msr;
    CPUState *cpu;

    /*
     * One write of the whole state, which sets the TSC to env->tsc and then
     * arms the LAPIC timer against it. The TSC runs on from here while
     * kvmclock continues from its stop value at vm_start(): done last, the
     * two stay in step for the guest.
     */
    CPU_FOREACH(cpu) {
        run_on_cpu(cpu, nyx_tsc_unsettle, RUN_ON_CPU_NULL);
    }
    cpu_synchronize_all_post_init();

    /*
     * Loading MSR_KVM_WALL_CLOCK makes KVM write the current wall clock to
     * the guest, the one write to RAM after the pages were restored.
     */
    if (wall_clock) {
        cpu_physical_memory_write(wall_clock, nyx_wall_clock,
                                  sizeof(nyx_wall_clock));
    }
}
