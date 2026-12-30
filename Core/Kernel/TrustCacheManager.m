#import "TrustCacheManager.h"
#import "TerminusCompat.h"
#import "CodeSignMonitor.h"
#import "MomentariusBypass.h"
#import "darksword.h"
#import "choma_helpers.h"
#import "choma_trustcache.h"
#import "Logger.h"

@implementation TrustCacheManager

+ (BOOL)injectTrustCacheWithCdhash:(NSData *)cdhash error:(NSError **)error {
    if (!ds_is_ready()) {
        if (error) *error = [NSError errorWithDomain:@"TC" code:-1
            userInfo:@{NSLocalizedDescriptionKey: @"KRW not ready"}];
        return NO;
    }
    if (cdhash.length != 20) {
        if (error) *error = [NSError errorWithDomain:@"TC" code:-2
            userInfo:@{NSLocalizedDescriptionKey: @"Invalid CDHash length"}];
        return NO;
    }

    CodeSignMonitorKind monitor = CodeSignMonitorDetect();
    BOOL ppLWrite = NO;
    if (monitor == CodeSignMonitorPPL) {
        // A12-A14: the trust cache lives in pmap_cs pages. The momentarius PPL
        // bypass turns the kernel write into a physical write through a window
        // PTE, which can reach those pages. Make sure the bypass is running
        // before touching the trust cache memory.
        if (!MomentariusBypassIsActive()) {
            NSError *bypassError = nil;
            if (!MomentariusBypassEnsure(&bypassError)) {
                NSString *msg = [NSString stringWithFormat:
                    @"Trust-cache injection blocked by %@. The momentarius PPL "
                    @"bypass is not active (%@); the bundle is installed but will "
                    @"be killed by AMFI at launch.",
                    CodeSignMonitorDescribe(monitor),
                    bypassError.localizedDescription ?: @"unknown error"];
                LOG_ERROR("%s", msg.UTF8String);
                if (error) *error = [NSError errorWithDomain:@"TC" code:-3
                    userInfo:@{NSLocalizedDescriptionKey : msg}];
                return NO;
            }
        }
        ppLWrite = MomentariusBypassIsActive();
        if (!ppLWrite) {
            NSString *msg = @"Trust-cache injection blocked by PPL: momentarius PPL write primitive unavailable";
            LOG_ERROR("%s", msg.UTF8String);
            if (error) *error = [NSError errorWithDomain:@"TC" code:-3
                userInfo:@{NSLocalizedDescriptionKey : msg}];
            return NO;
        }
        LOG_INFO("Trust-cache injection via momentarius PPL physical write");
    } else if (CodeSignMonitorBlocksTrustCacheInjection(monitor)) {
        // SPTM/TXM: TXM owns the trust caches, no bypass in this port.
        NSString *msg = [NSString stringWithFormat:
            @"Trust-cache injection blocked by %@. Terminus provides kernel r/w "
            @"without a monitor bypass, so an unsigned IPA cannot be permasigned "
            @"on this device. The bundle is installed but will be killed by AMFI "
            @"at launch.", CodeSignMonitorDescribe(monitor)];
        LOG_ERROR("%s", msg.UTF8String);
        if (error) *error = [NSError errorWithDomain:@"TC" code:-3
            userInfo:@{NSLocalizedDescriptionKey: msg}];
        return NO;
    }

    uint64_t kernelSlide = ds_get_kernel_slide();
    uint64_t tcUnslid = choma_find_trust_cache_by_data_scan();
    if (tcUnslid == 0) {
        if (error) *error = [NSError errorWithDomain:@"TC" code:-4
            userInfo:@{NSLocalizedDescriptionKey: @"Trust cache not found"}];
        return NO;
    }
    uint64_t tcAddr = tcUnslid + kernelSlide;

    uint32_t version = ds_kread32(tcAddr);
    if (version != 1 && version != 2) {
        if (error) *error = [NSError errorWithDomain:@"TC" code:-5
            userInfo:@{NSLocalizedDescriptionKey:
                [NSString stringWithFormat:@"Unknown TC version: %u", version]}];
        return NO;
    }
    uint32_t count = ds_kread32(tcAddr + 20);

    uint64_t cdhashArray = tcAddr + 24;
    uint64_t entriesByteSpan = (uint64_t)count * 20;

    uint64_t amfiDataSize = 0;
    uint64_t amfiDataStart = choma_get_amfi_data_range(&amfiDataSize);
    if (amfiDataStart == 0 || amfiDataSize == 0) {
        if (error) *error = [NSError errorWithDomain:@"TC" code:-6
            userInfo:@{NSLocalizedDescriptionKey: @"AMFI data range not found"}];
        return NO;
    }
    uint64_t dataEnd = amfiDataStart + kernelSlide + amfiDataSize;

    if (cdhashArray + entriesByteSpan > dataEnd || entriesByteSpan / 20 != count) {
        if (error) *error = [NSError errorWithDomain:@"TC" code:-7
            userInfo:@{NSLocalizedDescriptionKey: @"Trust cache entry count corrupt"}];
        return NO;
    }

    uint64_t newEntryOff = cdhashArray + entriesByteSpan;
    if (newEntryOff + 20 > dataEnd) {
        if (error) *error = [NSError errorWithDomain:@"TC" code:-8
            userInfo:@{NSLocalizedDescriptionKey: @"No slack space in TC data section"}];
        return NO;
    }

    for (uint32_t i = 0; i < count; i++) {
        uint8_t buf[20];
        ds_kreadbuf(cdhashArray + (uint64_t)i * 20, buf, 20);
        if (memcmp(buf, cdhash.bytes, 20) == 0) {
            LOG_INFO("CDHash already in trust cache (entry %u)", i);
            return YES;
        }
    }

    if (ppLWrite) {
        if (!MomentariusBypassWriteKernelVA(newEntryOff, cdhash.bytes, 20)) {
            if (error) *error = [NSError errorWithDomain:@"TC" code:-9
                userInfo:@{NSLocalizedDescriptionKey : @"PPL write of trust-cache entry failed"}];
            return NO;
        }
        uint32_t newCount = count + 1;
        if (!MomentariusBypassWriteKernelVA(tcAddr + 20, &newCount, sizeof(newCount))) {
            if (error) *error = [NSError errorWithDomain:@"TC" code:-9
                userInfo:@{NSLocalizedDescriptionKey : @"PPL write of trust-cache count failed"}];
            return NO;
        }
    } else {
        ds_kwritebuf(newEntryOff, cdhash.bytes, 20);
        ds_kwrite32(tcAddr + 20, count + 1);
    }
    uint32_t verifyCount = ds_kread32(tcAddr + 20);
    if (verifyCount != count + 1) {
        NSString *msg = [NSString stringWithFormat:
            @"Trust cache write did not stick (count %u, expected %u)", verifyCount, count + 1];
        LOG_ERROR("%s", msg.UTF8String);
        if (error) *error = [NSError errorWithDomain:@"TC" code:-10
            userInfo:@{NSLocalizedDescriptionKey : msg}];
        return NO;
    }
    LOG_INFO("Trust cache injected — new entry count: %u%s", count + 1,
             ppLWrite ? " (via PPL bypass)" : "");
    return YES;
}

@end