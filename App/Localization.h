#import <Foundation/Foundation.h>

// System-detected localization. The bundle ships en/ru/uk only; NSLocalizedString
// picks the best match from the user's preferred languages, falling back to en.
#define TSLoc(key) NSLocalizedString((key), nil)