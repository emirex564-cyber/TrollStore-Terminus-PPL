#ifndef MomentariusBypass_h
#define MomentariusBypass_h

#import <Foundation/Foundation.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN

// The momentarius PPL bypass (ported from Dopamine-iPhone11) gives the
// Terminus kernel r/w a physical write primitive that can reach the pages the
// kernel is not allowed to write: on A12/A13 (PPL) devices that includes the
// AMFI trust cache, which is what makes a CDHash injection survive a reboot
// of the trust-cache page protection and lets the installed IPA launch.

// YES when the running machine/OS build is one momentarius supports
// (iPhone12,3/12,5 on 24B119, or iPhone12,1/12,3/12,5 on 24B156).
BOOL MomentariusBypassSupported(void);

// Pre-fetches the kernelcache + SPTM/TXM images into Documents (pure userland,
// network + disk). Call it before the kernel exploit so the download never
// runs with the exploit armed. Safe to call repeatedly.
BOOL MomentariusBypassPrepareKernelcache(void);

// Ensures the kernelcache/XPF boot constants are available and runs the
// momentarius PPL bypass once. Safe to call repeatedly; never fatal.
BOOL MomentariusBypassEnsure(NSError * _Nullable * _Nullable error);

// YES once momentarius installed its PPL physical write primitive.
BOOL MomentariusBypassIsActive(void);

// Writes bytes to a kernel virtual address through the PPL physical write
// primitive (split per 16K page, translated via the kernel TTEP tables).
BOOL MomentariusBypassWriteKernelVA(uint64_t kva, const void *data, size_t size);

// Releases the bypass state (called on app termination).
void MomentariusBypassCleanup(void);

// Short human-readable state for logs.
NSString *MomentariusBypassStatusText(void);

NS_ASSUME_NONNULL_END

#endif /* MomentariusBypass_h */
