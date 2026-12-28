#import "CodeSignMonitor.h"
#import "offsets.h"
#import "Logger.h"

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <mach/machine.h>

// Captured from the exact kernelcache while XPF is live (see offsets.m).
// -1 means "kernelcache was not parsed", so fall back to CPU family + version.
extern int g_kernel_has_sptm;
extern int g_kernel_has_txm;
extern int g_kernel_has_ppl;

static CodeSignMonitorKind g_cached_kind = -1;

static BOOL cpu_is_arm64e(void) {
    cpu_subtype_t sub = 0;
    size_t sz = sizeof(sub);
    if (sysctlbyname("hw.cpusubtype", &sub, &sz, NULL, 0) != 0) return NO;
    return sub == CPU_SUBTYPE_ARM64E;
}

// SPTM ships on A15/M2 and later. A12–A14 use PPL. A11 and older (arm64) have
// no page-table monitor. Used only when the kernelcache flags are unavailable.
static BOOL cpu_is_a15_or_later(void) {
    cpu_subtype_t fam = 0;
    size_t sz = sizeof(fam);
    if (sysctlbyname("hw.cpufamily", &fam, &sz, NULL, 0) != 0) return NO;
    switch (fam) {
        case CPUFAMILY_ARM_BLIZZARD_AVALANCHE: // A15
        case CPUFAMILY_ARM_EVEREST_SAWTOOTH:   // A16
        case CPUFAMILY_ARM_COLL:               // A17
        case CPUFAMILY_ARM_IBIZA:              // A18
        case CPUFAMILY_ARM_TUPAI:
        case CPUFAMILY_ARM_TAHITI:
        case CPUFAMILY_ARM_DONAN:
            return YES;
        default:
            return NO;
    }
}

static BOOL ios_at_least(NSString *v) __attribute__((unused));
static BOOL ios_at_least(NSString *v) {
    return [[UIDevice currentDevice].systemVersion compare:v options:NSNumericSearch] != NSOrderedAscending;
}

CodeSignMonitorKind CodeSignMonitorDetect(void) {
    if (g_cached_kind >= 0) return g_cached_kind;

    CodeSignMonitorKind kind;

    if (g_kernel_has_sptm == 1) {
        // The kernelcache fileset carries an SPTM image. On iOS 17+ this is
        // paired with TXM, which owns the trust caches.
        kind = CodeSignMonitorSPTM;
    } else if (g_kernel_has_sptm == 0 && g_kernel_has_ppl == 1) {
        kind = CodeSignMonitorPPL;
    } else if (g_kernel_has_sptm == 0 && g_kernel_has_ppl == 0) {
        kind = CodeSignMonitorNone;
    } else {
        // Kernelcache flags unavailable: infer from hardware. A15/M2+ is SPTM
        // (paired with TXM on iOS 17+); A12–A14 arm64e is PPL; arm64 has none.
        if (!cpu_is_arm64e()) {
            kind = CodeSignMonitorNone;
        } else if (cpu_is_a15_or_later()) {
            kind = CodeSignMonitorSPTM;
        } else {
            kind = CodeSignMonitorPPL;
        }
    }

    g_cached_kind = kind;
    LOG_INFO("Code-signing monitor: %s", CodeSignMonitorDescribe(kind).UTF8String);
    return kind;
}

NSString *CodeSignMonitorDescribe(CodeSignMonitorKind kind) {
    switch (kind) {
        case CodeSignMonitorNone:
            return @"none (pre-PPL — trust cache in writable kernel __DATA)";
        case CodeSignMonitorPPL:
            return @"PPL (trust cache in pmap_cs — kernel cannot write)";
        case CodeSignMonitorSPTM:
            return @"SPTM/TXM (trust cache monitor-owned — kernel cannot write)";
    }
    return @"unknown";
}

BOOL CodeSignMonitorBlocksTrustCacheInjection(CodeSignMonitorKind kind) {
    return kind != CodeSignMonitorNone;
}