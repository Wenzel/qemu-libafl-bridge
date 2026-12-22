/*
 * Nyx auxiliary buffer: the 4 KiB file shared with the fuzzer frontend
 * (kafl_fuzzer/worker/qemu_aux_buffer.py). Its layout is frontend ABI.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef HW_I386_NYX_AUX_BUFFER_H
#define HW_I386_NYX_AUX_BUFFER_H

#define NYX_AUX_MAGIC   0x54502d554d4551ULL
#define NYX_AUX_VERSION 3
/*
 * The frontend compares this against its own constant: the summed sizes of
 * the five sections, counting misc as its length field plus one data byte.
 */
#define NYX_AUX_HASH    0x54

/* NyxAuxResult.exec_result_code */
enum {
    NYX_RC_SUCCESS   = 0,
    NYX_RC_CRASH     = 1,
    NYX_RC_HPRINTF   = 2,
    NYX_RC_TIMEOUT   = 3,
    NYX_RC_ABORTED   = 5,
    NYX_RC_SANITIZER = 6,
    NYX_RC_STARVED   = 7,
};

/* NyxAuxResult.state */
enum {
    NYX_STATE_LOADER  = 2, /* agent reached NEXT_PAYLOAD before its first RELEASE */
    NYX_STATE_FUZZING = 3, /* root snapshot taken */
};

/* Written once by the device. */
typedef struct NyxAuxHeader {
    uint64_t magic;
    uint16_t version;
    uint16_t hash;
} QEMU_PACKED NyxAuxHeader;

/* Written by the device; the frontend ignores it. */
typedef struct NyxAuxCaps {
    uint8_t redqueen;
    uint8_t agent_timeout_detection;
    uint8_t agent_trace_bitmap;
    uint8_t agent_ijon_trace_bitmap;
    uint32_t agent_input_buffer_size;
    uint32_t agent_coverage_bitmap_size;
} QEMU_PACKED NyxAuxCaps;

/* Written by the frontend; read by the device when @changed is set. */
typedef struct NyxAuxConfig {
    uint8_t changed;
    uint8_t timeout_sec;
    uint32_t timeout_usec;
    uint8_t redqueen_mode;
    uint8_t trace_mode;
    uint8_t reload_mode;
    uint8_t verbose_level;
    uint8_t page_dump_mode;
    uint64_t page_addr;
    uint8_t protect_payload_buffer;
    uint8_t discard_tmp_snapshot;
} QEMU_PACKED NyxAuxConfig;

/* Written by the device. */
typedef struct NyxAuxResult {
    uint8_t state;
    uint8_t exec_done;
    uint8_t exec_result_code;
    uint8_t reloaded;
    uint8_t pt_overflow;
    uint8_t page_not_found;
    uint8_t tmp_snapshot_created;
    uint8_t padding;
    uint64_t page_addr;
    uint32_t dirty_pages;
    uint32_t pt_trace_size;
    uint32_t bb_coverage;
    uint32_t runtime_usec;
    uint32_t runtime_sec;
} QEMU_PACKED NyxAuxResult;

/* hprintf text, or the reason of an abort or a crash. */
typedef struct NyxAuxMisc {
    uint16_t len;
    uint8_t data[2686];
} QEMU_PACKED NyxAuxMisc;

typedef struct NyxAuxBuffer {
    NyxAuxHeader header;
    uint8_t header_pad[128 - sizeof(NyxAuxHeader)];
    NyxAuxCaps caps;
    uint8_t caps_pad[256 - sizeof(NyxAuxCaps)];
    NyxAuxConfig config;
    uint8_t config_pad[512 - sizeof(NyxAuxConfig)];
    NyxAuxResult result;
    uint8_t result_pad[512 - sizeof(NyxAuxResult)];
    NyxAuxMisc misc;
} QEMU_PACKED NyxAuxBuffer;

QEMU_BUILD_BUG_ON(offsetof(NyxAuxBuffer, caps) != 128);
QEMU_BUILD_BUG_ON(offsetof(NyxAuxBuffer, config) != 384);
QEMU_BUILD_BUG_ON(offsetof(NyxAuxBuffer, result) != 896);
QEMU_BUILD_BUG_ON(offsetof(NyxAuxBuffer, misc) != 1408);
QEMU_BUILD_BUG_ON(sizeof(NyxAuxBuffer) != 4096);
QEMU_BUILD_BUG_ON(sizeof(NyxAuxHeader) + sizeof(NyxAuxCaps) +
                  sizeof(NyxAuxConfig) + sizeof(NyxAuxResult) +
                  offsetof(NyxAuxMisc, data) + 1 != NYX_AUX_HASH);

#endif
