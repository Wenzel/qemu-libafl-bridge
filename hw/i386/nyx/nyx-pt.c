/*
 * Nyx Intel PT tracing. Placeholder until the PT slice lands.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "nyx.h"

bool nyx_pt_init(const NyxPtConfig *cfg, Error **errp)
{
    return true;
}

void nyx_pt_set_ip_filter(unsigned n, uint64_t start, uint64_t end)
{
}

void nyx_pt_set_cr3(CPUState *cpu, uint64_t cr3)
{
}

void nyx_pt_start_session(CPUState *cpu)
{
}

void nyx_pt_start(CPUState *cpu)
{
}

void nyx_pt_stop(CPUState *cpu, NyxPtResult *res)
{
    *res = (NyxPtResult){ 0 };
}
