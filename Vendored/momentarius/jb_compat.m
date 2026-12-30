#include "jb_compat.h"
#include "krw.h"
#include "darksword.h"
#include "offsets.h"
#include "utils.h"
#include "xpaci.h"
#include <errno.h>

struct kernel_primitives gPrimitives = {0};
momentarius_boot_t gBoot = {0};
struct tt_level arm_tt_level[4];
uint32_t gBootVmMapPmapOffset = 0;

static int tt_kreadbuf(uint64_t kaddr, void *out, size_t size) {
    if (!krw_is_ready()) return -1;
    return krw_kreadbuf(kaddr, out, size) == KRWStatusOK ? 0 : -1;
}

static int tt_kwritebuf(uint64_t kaddr, const void *in, size_t size) {
    if (!krw_is_ready()) return -1;
    return krw_kwritebuf(kaddr, in, size) == KRWStatusOK ? 0 : -1;
}

int kreadbuf(uint64_t kaddr, void *out, size_t size) { return tt_kreadbuf(kaddr, out, size); }
int kwritebuf(uint64_t kaddr, const void *in, size_t size) { return tt_kwritebuf(kaddr, in, size); }

uint64_t kread64(uint64_t va) {
    uint64_t v = 0;
    kreadbuf(va, &v, sizeof(v));
    return v;
}
uint32_t kread32(uint64_t va) {
    uint32_t v = 0;
    kreadbuf(va, &v, sizeof(v));
    return v;
}
uint16_t kread16(uint64_t va) {
    uint16_t v = 0;
    kreadbuf(va, &v, sizeof(v));
    return v;
}
uint8_t kread8(uint64_t va) {
    uint8_t v = 0;
    kreadbuf(va, &v, sizeof(v));
    return v;
}
uint64_t kread_ptr(uint64_t va) { return UNSIGN_PTR(kread64(va)); }

int kwrite64(uint64_t va, uint64_t v) { return kwritebuf(va, &v, sizeof(v)); }
int kwrite32(uint64_t va, uint32_t v) { return kwritebuf(va, &v, sizeof(v)); }
int kwrite16(uint64_t va, uint16_t v) { return kwritebuf(va, &v, sizeof(v)); }
int kwrite8(uint64_t va, uint8_t v) { return kwritebuf(va, &v, sizeof(v)); }

uint64_t physread64(uint64_t pa) {
    uint64_t va = phystokv(pa);
    if (va == 0) return 0;
    return kread64(va);
}
uint32_t physread32(uint64_t pa) {
    uint64_t va = phystokv(pa);
    if (va == 0) return 0;
    return kread32(va);
}

uint64_t phystokv(uint64_t pa) {
    if (pa == 0) return 0;
    if (gBoot.ptovTable) {
        struct { uint64_t pa; uint64_t va; uint64_t len; } tbl[8];
        if (kreadbuf(gBoot.ptovTable, tbl, sizeof(tbl)) == 0) {
            for (int i = 0; i < 8 && tbl[i].len != 0; i++) {
                if (pa >= tbl[i].pa && pa < tbl[i].pa + tbl[i].len) {
                    return pa - tbl[i].pa + tbl[i].va;
                }
            }
        }
        if (gBoot.physBase && gBoot.virtBase) return pa - gBoot.physBase + gBoot.virtBase;
        return 0;
    }
    if (gBoot.physBase && gBoot.virtBase &&
        pa >= gBoot.physBase && pa - gBoot.physBase < gBoot.physSize) {
        return pa - gBoot.physBase + gBoot.virtBase;
    }
    return 0;
}

uint64_t vtophys_lvl(uint64_t tte_ttep, uint64_t va, uint64_t *leaf_level, uint64_t *leaf_tte_ttep) {
    const uint64_t ROOT_LEVEL = PMAP_TT_L1_LEVEL;
    const uint64_t LEAF_LEVEL = leaf_level ? *leaf_level : PMAP_TT_L3_LEVEL;
    bool physical = !(bool)(tte_ttep & 0xf000000000000000ULL);

    for (uint64_t curLevel = ROOT_LEVEL; curLevel <= LEAF_LEVEL; curLevel++) {
        if (curLevel > PMAP_TT_L3_LEVEL) return 0;
        struct tt_level *lvlp = &arm_tt_level[curLevel];
        uint64_t tteIndex = (va & lvlp->indexMask) >> lvlp->shift;
        uint64_t tteEntry = 0;
        if (physical) {
            uint64_t tte_pa = tte_ttep + (tteIndex * sizeof(uint64_t));
            tteEntry = physread64(tte_pa);
            if (leaf_tte_ttep) *leaf_tte_ttep = tte_pa;
        } else {
            uint64_t tte_va = tte_ttep + (tteIndex * sizeof(uint64_t));
            tteEntry = kread64(tte_va);
            if (leaf_tte_ttep) *leaf_tte_ttep = tte_va;
        }
        if (leaf_level) *leaf_level = curLevel;
        if ((tteEntry & lvlp->validMask) != lvlp->validMask) {
            errno = 1042;
            return 0;
        }
        if ((tteEntry & lvlp->typeMask) == lvlp->typeBlock) {
            return ((tteEntry & ARM_TTE_PA_MASK & ~lvlp->offMask) | (va & lvlp->offMask));
        }
        if (physical) {
            tte_ttep = tteEntry & ARM_TTE_TABLE_MASK;
        } else {
            tte_ttep = phystokv(tteEntry & ARM_TTE_TABLE_MASK);
            if (!tte_ttep) return 0;
        }
    }
    return tte_ttep;
}

uint64_t vtophys(uint64_t tte_ttep, uint64_t va) {
    uint64_t level = PMAP_TT_L3_LEVEL;
    return vtophys_lvl(tte_ttep, va, &level, NULL);
}

uint64_t kvtophys(uint64_t va) {
    if (!gBoot.cpuTTEP) return 0;
    return vtophys(gBoot.cpuTTEP, va);
}

void momentarius_translation_init(void) {
    arm_tt_level[0] = (struct tt_level){ ARM_16K_TT_L0_OFFMASK, ARM_16K_TT_L0_SHIFT,
        ARM_16K_TT_L0_INDEX_MASK, ARM_TTE_VALID, ARM_TTE_TYPE_MASK, ARM_TTE_TYPE_BLOCK };
    arm_tt_level[1] = (struct tt_level){ ARM_16K_TT_L1_OFFMASK, ARM_16K_TT_L1_SHIFT,
        ARM_16K_TT_L1_INDEX_MASK, ARM_TTE_VALID, ARM_TTE_TYPE_MASK, ARM_TTE_TYPE_BLOCK };
    arm_tt_level[2] = (struct tt_level){ ARM_16K_TT_L2_OFFMASK, ARM_16K_TT_L2_SHIFT,
        ARM_16K_TT_L2_INDEX_MASK, ARM_TTE_VALID, ARM_TTE_TYPE_MASK, ARM_TTE_TYPE_BLOCK };
    arm_tt_level[3] = (struct tt_level){ ARM_16K_TT_L3_OFFMASK, ARM_16K_TT_L3_SHIFT,
        ARM_16K_TT_L3_INDEX_MASK, ARM_TTE_VALID, ARM_TTE_TYPE_MASK, 2 /* L3BLOCK */ };

    gPrimitives.kreadbuf = tt_kreadbuf;
    gPrimitives.kwritebuf = tt_kwritebuf;
    gPrimitives.krwMinSafeReadSize = 0;
    gPrimitives.phystokv = phystokv;
    gPrimitives.vtophys = vtophys;
}
