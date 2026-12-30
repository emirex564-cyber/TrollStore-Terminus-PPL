#ifndef MOMENTARIUS_JB_COMPAT_H
#define MOMENTARIUS_JB_COMPAT_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <mach/mach.h>

/* darksword / darksword-utils entries the ported code calls */
uint64_t proc_self(void);
uint64_t proc_task(uint64_t proc);
uint64_t procbypid(pid_t targetpid);
uint64_t task_self(void);
uint64_t task_get_ipc_port_kobject(uint64_t task, mach_port_t port);

extern uint32_t off_task_map;
extern uint32_t off_proc_p_fd;
extern uint32_t off_filedesc_fd_ofiles;
extern uint32_t off_fileproc_fp_glob;
extern uint32_t off_fileglob_fg_data;

/* Minimal libjailbreak-style shim for the ported momentarius PPL bypass.
 * The real implementation lives on top of the Terminus KRW (ds_*). */

struct kernel_primitives {
    int (*kreadbuf)(uint64_t kaddr, void *output, size_t size);
    int (*kwritebuf)(uint64_t kaddr, const void *input, size_t size);
    int (*physreadbuf)(uint64_t physaddr, void *output, size_t size);
    int (*physwritebuf)(uint64_t physaddr, const void *input, size_t size);
    unsigned krwMinSafeReadSize;
    uint64_t (*vtophys)(uint64_t ttep, uint64_t va);
    uint64_t (*phystokv)(uint64_t pa);
};
extern struct kernel_primitives gPrimitives;

/* Boot constants: resolved once from the kernelcache (XPF) and the live kernel. */
typedef struct {
    uint64_t physBase;
    uint64_t physSize;
    uint64_t virtBase;
    uint64_t cpuTTEP;
    uint64_t pointerMask;
    uint64_t ptovTable;   /* slid kernel VA of ptov_table[], 0 when unresolved */
    bool ready;
} momentarius_boot_t;
extern momentarius_boot_t gBoot;
extern uint32_t gBootVmMapPmapOffset;

#define kconstant(name) (gBoot.name)
#define PAC_MASK (gBoot.pointerMask)
#define SIGN_PTR(p) ((p) & (1ULL << 55))
#define UNSIGN_PTR(p) (SIGN_PTR(p) ? ((p) | PAC_MASK) : ((p) & ~PAC_MASK))

/* PTE bits (libjailbreak pte.h subset) */
#define ARM_TTE_VALID          0x0000000000000001ULL
#define ARM_TTE_TYPE_MASK      0x0000000000000002ULL
#define ARM_TTE_TYPE_BLOCK     0x0000000000000000ULL
#define ARM_TTE_TABLE_MASK     0x0000fffffffff000ULL
#define ARM_TTE_PA_MASK        0x0000fffffffff000ULL

#define PMAP_TT_L0_LEVEL 0
#define PMAP_TT_L1_LEVEL 1
#define PMAP_TT_L2_LEVEL 2
#define PMAP_TT_L3_LEVEL 3

/* 16K translation table geometry (all Terminus targets are A9+) */
#define ARM_16K_TT_L0_OFFMASK    0x00007fffffffffffULL
#define ARM_16K_TT_L0_SHIFT      47
#define ARM_16K_TT_L0_INDEX_MASK 0x0000800000000000ULL
#define ARM_16K_TT_L1_OFFMASK    0x0000000fffffffffULL
#define ARM_16K_TT_L1_SHIFT      36
#define ARM_16K_TT_L1_INDEX_MASK 0x0000007000000000ULL
#define ARM_16K_TT_L2_OFFMASK    0x0000000001ffffffULL
#define ARM_16K_TT_L2_SHIFT      25
#define ARM_16K_TT_L2_INDEX_MASK 0x0000000ffe000000ULL
#define ARM_16K_TT_L3_OFFMASK    0x0000000000003fffULL
#define ARM_16K_TT_L3_SHIFT      14
#define ARM_16K_TT_L3_INDEX_MASK 0x0000000001ffc000ULL

struct tt_level {
    uint64_t offMask;
    uint64_t shift;
    uint64_t indexMask;
    uint64_t validMask;
    uint64_t typeMask;
    uint64_t typeBlock;
};
extern struct tt_level arm_tt_level[4];

#define vm_real_kernel_page_size ((uint64_t)0x4000ULL)
#define trunc_page_kernel(x) ((uint64_t)(x) & ~(uint64_t)0x3FFFULL)

void momentarius_translation_init(void);
uint64_t phystokv(uint64_t pa);
uint64_t vtophys_lvl(uint64_t ttep, uint64_t va, uint64_t *leaf_level, uint64_t *leaf_tte_ttep);
uint64_t vtophys(uint64_t ttep, uint64_t va);
uint64_t kvtophys(uint64_t va);

int kreadbuf(uint64_t kaddr, void *out, size_t size);
int kwritebuf(uint64_t kaddr, const void *in, size_t size);
uint64_t kread64(uint64_t va);
uint32_t kread32(uint64_t va);
uint16_t kread16(uint64_t va);
uint8_t kread8(uint64_t va);
uint64_t kread_ptr(uint64_t va);
int kwrite64(uint64_t va, uint64_t v);
int kwrite32(uint64_t va, uint32_t v);
int kwrite16(uint64_t va, uint16_t v);
int kwrite8(uint64_t va, uint8_t v);
uint64_t physread64(uint64_t pa);
uint32_t physread32(uint64_t pa);

/* IOSurface physical mapping (primitives_IOSurface.m subset, iOS 26/27 offsets). */
int IOSurface_map_withCacheMode(uint64_t pa, uint64_t size, void **uaddr, uint32_t cacheMode);

#endif /* MOMENTARIUS_JB_COMPAT_H */
