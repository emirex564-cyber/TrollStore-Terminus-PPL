#ifndef TerminusCompat_h
#define TerminusCompat_h

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Bridges the DarkSword KRW contract (darksword.h) onto the Terminus public
// buffer API (krw.h). The vendored post-exploit code — sandbox escape, TaskRop
// RemoteCall, ChOma helpers, proc/thread utilities — calls ds_* unchanged.
//
// Terminus exposes only krw_kreadbuf/krw_kwritebuf, which already preserve
// bytes outside the requested range and accept unaligned, page-crossing
// ranges. Every scalar and zone helper here is therefore a thin wrapper over
// those two functions; no DarkSword 32-byte early-KRW granularity is needed.

// Tears the Terminus session down. Must run before process exit: the socket
// carrier owns an app-backed receive-queue header until krw_deinit restores
// the six kernel queue words. Closing the socket first can panic the kernel.
void terminus_compat_shutdown(void);

// YES when the running kernel exposes a code-signing monitor (SPTM/TXM or PPL)
// that places trust caches outside kernel-writable memory. Cached after first
// probe. See CodeSignMonitor.h.
BOOL terminus_compat_has_code_signing_monitor(void);

NS_ASSUME_NONNULL_END

#endif /* TerminusCompat_h */