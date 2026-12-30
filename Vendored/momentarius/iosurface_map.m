#import "jb_compat.h"
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <mach/mach.h>
#import "utils.h"

/* The few IOSurface / IOMemoryDescriptor offsets momentarius needs to make an
 * IOSurface back a chosen physical address range. Values are the iOS 17.4+ /
 * iOS 26+ non-SPTM layout that libjailbreak uses (IOSurface 0x30, IOMachPort 0x20);
 * the physical-range list itself is patched in place through the kernel write
 * primitive (krwMinSafeReadSize == 0 in this port). */
#define TT_IOSURFACE_MEMORY_DESCRIPTOR_OFF 0x30
#define TT_IOMACHPORT_OBJECT_OFF           0x20

static mach_port_t TT_iosurface_get_port(uint32_t cacheMode) {
    IOSurfaceRef surfaceRef = NULL;
    if (cacheMode != 0) {
        surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)@{
            (__bridge NSString *)kIOSurfaceWidth : @120,
            (__bridge NSString *)kIOSurfaceHeight : @120,
            (__bridge NSString *)kIOSurfaceBytesPerElement : @4,
            (__bridge NSString *)kIOSurfaceCacheMode : @(cacheMode),
        });
    } else {
        surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)@{
            (__bridge NSString *)kIOSurfaceWidth : @120,
            (__bridge NSString *)kIOSurfaceHeight : @120,
            (__bridge NSString *)kIOSurfaceBytesPerElement : @4,
        });
    }
    if (!surfaceRef) return MACH_PORT_NULL;

    mach_port_t port = IOSurfaceCreateMachPort(surfaceRef);
    void *base = IOSurfaceGetBaseAddress(surfaceRef);
    if (base) *(uint64_t *)base = 1337;
    IOSurfaceDecrementUseCount(surfaceRef);
    CFRelease(surfaceRef);
    return port;
}

int IOSurface_map_withCacheMode(uint64_t pa, uint64_t size, void **uaddr, uint32_t cacheMode) {
    if (!uaddr) return -1;
    *uaddr = NULL;
    mach_port_t surfaceMachPort = TT_iosurface_get_port(cacheMode);
    if (!MACH_PORT_VALID(surfaceMachPort)) return -1;

    uint64_t surfaceSendRight = task_get_ipc_port_kobject(task_self(), surfaceMachPort);
    if (TT_IOMACHPORT_OBJECT_OFF) {
        surfaceSendRight = kread_ptr(surfaceSendRight + TT_IOMACHPORT_OBJECT_OFF);
    }
    uint64_t surface = kread_ptr(surfaceSendRight + 0x18);
    uint64_t desc = kread_ptr(surface + TT_IOSURFACE_MEMORY_DESCRIPTOR_OFF);
    if (!desc) return -1;
    uint64_t ranges = kread_ptr(desc + 0x60);
    if (!ranges) return -1;

    kwrite64(ranges, pa);
    kwrite64(ranges + 8, size);

    kwrite64(desc + 0x50, size);                 /* set_size */
    kwrite64(desc + 0x70, 0);
    kwrite64(desc + 0x18, 0);
    kwrite64(desc + 0x90, 0);
    kwrite8(desc + 0x88, 1);                     /* set_wired(true) */
    uint32_t flags = kread32(desc + 0x20);
    kwrite8(desc + 0x20, (uint8_t)((flags & ~0x410u) | 0x20u));
    kwrite64(desc + 0x28, 0);                    /* set_memRef(0) */

    IOSurfaceRef mappedSurfaceRef = IOSurfaceLookupFromMachPort(surfaceMachPort);
    if (!mappedSurfaceRef) return -1;
    *uaddr = IOSurfaceGetBaseAddress(mappedSurfaceRef);
    return *uaddr ? 0 : -1;
}
