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
#include "exec/target_page.h"
#include "io/channel-buffer.h"
#include "migration/blocker.h"
#include "migration/global_state.h"
#include "migration/qemu-file.h"
#include "migration/savevm.h"
#include "system/cpus.h"
#include "system/memory.h"
#include "system/ramblock.h"
#include "system/runstate.h"
#include "nyx.h"

typedef struct NyxRamCopy {
    RAMBlock *rb;
    ram_addr_t len;
    uint8_t *data;
} NyxRamCopy;

static GArray *nyx_ram;         /* NyxRamCopy, in ram_list order */
static uint8_t *nyx_dev_state;  /* qemu_save_device_state() stream */
static size_t nyx_dev_state_len;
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

    /* Keep KVM state from being read back over what is loaded. */
    cpu_synchronize_all_pre_loadvm();
    if (qemu_load_device_state(f, &err) < 0) {
        error_reportf_err(err, "nyx: loading device state failed: ");
        exit(1);
    }
    qemu_fclose(f);
}

/*
 * Copy the pages dirtied since the last call back from the root copy. The
 * copy goes through the host mapping, which neither QEMU nor KVM logs.
 *
 * A reset is not logged either where it rewrites the fw_cfg blob ROMs (ACPI
 * tables) in rom_reset(): after one, @roms copies every ROM block back whole.
 */
static uint32_t nyx_ram_restore(bool roms)
{
    uint32_t pages = 0;
    unsigned i = 0;
    RAMBlock *rb;

    RCU_READ_LOCK_GUARD();

    RAMBLOCK_FOREACH(rb) {
        NyxRamCopy *c;
        DirtyBitmapSnapshot *snap;
        uint8_t *host = qemu_ram_get_host_addr(rb);
        bool whole = roms && memory_region_is_rom(rb->mr);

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

        /* Syncs the KVM log (bitmap or dirty ring) for this block first. */
        snap = memory_region_snapshot_and_clear_dirty(rb->mr, 0, c->len,
                                                      DIRTY_MEMORY_MIGRATION);
        for (ram_addr_t off = 0; off < c->len; off += TARGET_PAGE_SIZE) {
            if (whole || memory_region_snapshot_get_dirty(rb->mr, snap, off,
                                                          TARGET_PAGE_SIZE)) {
                memcpy(host + off, c->data + off, TARGET_PAGE_SIZE);
                pages++;
            }
        }
        g_free(snap);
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
}

uint32_t nyx_snapshot_restore(void)
{
    uint32_t pages;

    assert(nyx_ram && !runstate_is_running());

    /*
     * Same sequence as load_snapshot(). The stream leaves out vmstate
     * subsections that were not needed at save time, so only a reset returns
     * that state (pending exceptions, optional MSRs) to what the snapshot
     * had; it also makes KVM take the TSC written afterwards as a new value
     * instead of syncing it to the previous write. RAM goes before the
     * devices because post_load handlers and KVM may read guest memory.
     */
    qemu_system_reset(SHUTDOWN_CAUSE_SNAPSHOT_LOAD);
    pages = nyx_ram_restore(true);
    nyx_device_load();
    /* Loading MSR_KVM_WALL_CLOCK makes KVM rewrite the guest's wall clock. */
    pages += nyx_ram_restore(false);

    return pages;
}
