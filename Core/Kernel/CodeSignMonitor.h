#ifndef CodeSignMonitor_h
#define CodeSignMonitor_h

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Which page-table / code-signing monitor the running kernel uses. This decides
// whether a trust-cache CDHash can be written with kernel read/write at all.
typedef NS_ENUM(NSInteger, CodeSignMonitorKind) {
    // Pre-PPL hardware: loadable trust caches sit in writable kernel __DATA.
    // Injection is possible with kernel r/w alone.
    CodeSignMonitorNone = 0,
    // A12–A14 (Page Protection Layer): trust caches live in pmap_cs pages the
    // kernel may not write. Needs a PPL bypass on top of kernel r/w.
    CodeSignMonitorPPL,
    // A15/M2+ on iOS 17+ (Secure Page Table Monitor + Trusted Execution
    // Monitor): TXM holds trust caches, the provisioning-profile registry and
    // signature objects in memory never mapped writable to the kernel. Needs a
    // monitor bug on top of kernel r/w.
    CodeSignMonitorSPTM,
};

// Detected from the exact kernelcache via XPF (gXPF.sptm / gXPF.txm /
// kernelPPLTextSection), captured while XPF is live during offset resolution.
// Falls back to CPU family + iOS version when the kernelcache was not parsed.
CodeSignMonitorKind CodeSignMonitorDetect(void);

NSString *CodeSignMonitorDescribe(CodeSignMonitorKind kind);

// YES when this monitor places trust caches outside kernel-writable memory, so
// a CDHash injection must be refused rather than attempted. Writing such a
// frame with kernel r/w faults and can panic the device.
BOOL CodeSignMonitorBlocksTrustCacheInjection(CodeSignMonitorKind kind);

NS_ASSUME_NONNULL_END

#endif /* CodeSignMonitor_h */