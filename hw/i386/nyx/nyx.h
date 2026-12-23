/*
 * Nyx fuzzing device: interfaces between the device model (nyx.c), the root
 * snapshot (nyx-snapshot.c) and Intel PT tracing (nyx-pt.c).
 *
 * One device instance and one vCPU are supported; the snapshot and PT modules
 * keep their state in file-scope statics.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef HW_I386_NYX_H
#define HW_I386_NYX_H

#include "hw/core/cpu.h"

#define TYPE_NYX "nyx"

/*
 * Root snapshot (nyx-snapshot.c).
 *
 * Both functions run on the main thread with the BQL held and the VM stopped
 * (vm_stop() completed, so every vCPU is parked outside KVM_RUN).
 */

/*
 * Copy all RAM and device state, then start dirty tracking. Called once, and
 * followed by a restore: the guest's TSC is not kept from running on.
 */
void nyx_snapshot_create(void);

/*
 * Put RAM pages dirtied since the last create/restore and all device state
 * back to the root snapshot. Returns the number of RAM pages copied back.
 * The vCPU state is the snapshot's in QEMU only (guest memory can be accessed
 * through the vCPU) until nyx_snapshot_resume().
 */
uint32_t nyx_snapshot_restore(void);

/*
 * Write the restored vCPU state to KVM. This sets the guest's TSC, which then
 * runs in host time: call it last before vm_start().
 */
void nyx_snapshot_resume(void);

/*
 * Diagnostic: save the device state again and compare it with the snapshot's.
 * Returns NULL if a restore brought everything back, else the device sections
 * that differ (idstr, offset of the first difference, lengths), to g_free().
 *
 * Two devices read the time when they are saved, and differ for that alone:
 * "mc146818rtc" unless it runs on the VM clock (-rtc clock=vm), "kvmclock"
 * after an execution that the guest ended by a shutdown, reset or panic.
 */
char *nyx_snapshot_verify(void);

/*
 * Intel PT tracing through perf, decoded by libxdc into the coverage bitmap
 * (nyx-pt.c).
 *
 * Threading: nyx_pt_init() runs in device realize. Every other function runs
 * with the BQL held, either on the vCPU thread (hypercall handler) or on the
 * main thread with the VM stopped.
 */

typedef struct NyxPtConfig {
    const char *workdir;         /* holds page_cache.{lock,addr,dump} */
    uint32_t worker_id;
    uint8_t *bitmap;             /* shared with the frontend, one byte per edge */
    uint32_t bitmap_size;
    const char *cr3_filter_mode; /* "hw", "sw", or NULL to probe the kernel */
    bool dump_pt_trace;          /* raw PT to <workdir>/pt_trace_dump_<id> */
    /* edges of an execution as "from,to,count" lines, see nyx_pt_set_edge_trace() */
    const char *edge_trace_path;
} NyxPtConfig;

typedef struct NyxPtResult {
    uint32_t trace_size;      /* PT bytes decoded for this execution */
    uint32_t bb_coverage;     /* basic blocks seen by the decoder */
    bool overflow;            /* trace lost or undecodable: bitmap is trashed */
    bool page_fault;          /* decoder could not read a code page */
    uint64_t page_fault_addr;
} NyxPtResult;

/* Host preflight, CR3 filter mode selection, page cache. */
bool nyx_pt_init(const NyxPtConfig *cfg, Error **errp);

/*
 * Trace only [start, end), start < end. n < 4. Only before
 * nyx_pt_start_session().
 */
void nyx_pt_set_ip_filter(unsigned n, uint64_t start, uint64_t end);

/*
 * Trace only the address space with this page-aligned CR3 (PT compares it
 * from bit 5 up); 0 traces all of them. Hardware filter or libxdc filter, as
 * selected at init. Never called while tracing is on.
 */
void nyx_pt_set_cr3(CPUState *cpu, uint64_t cr3);

/*
 * Diagnostic mode, needs edge_trace_path: while on, the decoder reports the
 * addresses of every edge instead of filling the bitmap, and nyx_pt_stop()
 * writes them to the file.
 */
void nyx_pt_set_edge_trace(bool on);

/* Apply the IP filters and create the decoder. Called once, before the
 * first nyx_pt_start(). */
void nyx_pt_start_session(CPUState *cpu);

/* Zero the bitmap, drop stale trace data, start tracing. */
void nyx_pt_start(void);

/*
 * Stop tracing and decode what is left into the bitmap. A call while tracing
 * is off does nothing and zeroes *res.
 */
void nyx_pt_stop(CPUState *cpu, NyxPtResult *res);

#endif
