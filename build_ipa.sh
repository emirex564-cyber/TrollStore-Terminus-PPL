#!/usr/bin/env bash
# Build TrollStoreTerminus into an unsigned IPA.
#
# Terminus targets iOS 27.0-27.2.1 and needs the Xcode 27 / iPhoneOS27 SDK.
# On Xcode 26 the Terminus sources will not compile; run this on an Xcode 27
# machine (or let .github/workflows/build.yml do it on the xcode-27 runner).
#
# Steps: build libxpf.dylib -> generate Xcode project -> xcodebuild -> package IPA.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

CONFIG="${CONFIG:-Release}"
DERIVED="${DERIVED:-$ROOT/build/DerivedData}"
ARTIFACTS="${ARTIFACTS:-$ROOT/build/artifacts}"
SCHEME="TrollStoreTerminus"
PROJECT="TrollStoreTerminus.xcodeproj"

LDID="$(command -v ldid || echo /opt/local/bin/ldid)"
if [[ ! -x "$LDID" ]]; then
  echo "==> ldid missing; installing via Homebrew"
  brew install ldid
  LDID="$(command -v ldid)"
fi
# The XPF Makefile invokes `ldid` from PATH.
export PATH="$(dirname "$LDID"):$PATH"

echo "==> SDK: $(xcrun --sdk iphoneos --show-sdk-path)"
echo "==> Xcode: $(xcodebuild -version | head -1)"

# 1. XPF patchfinder dylib (bundles upstream ChOma + img4lib). The Makefile
#    links it with install_name @rpath/libxpf.dylib and ldid-signs it, so it
#    resolves from Frameworks/ via LD_RUNPATH_SEARCH_PATHS. CommonCrypto +
#    libcompression back the crypto/decompression.
echo "==> Building libxpf.dylib"
make -C Vendored/xpf output/ios/libxpf.dylib
mkdir -p Vendored/lib
cp -f Vendored/xpf/output/ios/libxpf.dylib Vendored/lib/libxpf.dylib

# 2. Generate the Xcode project from project.yml.
if ! command -v xcodegen >/dev/null 2>&1; then
  echo "==> xcodegen missing; installing via Homebrew"
  brew install xcodegen
fi
echo "==> Generating $PROJECT"
xcodegen generate

# 3. Build the app (unsigned).
echo "==> Building $SCHEME ($CONFIG, iphoneos)"
xcodebuild \
  -project "$PROJECT" \
  -scheme "$SCHEME" \
  -configuration "$CONFIG" \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath "$DERIVED" \
  CODE_SIGNING_ALLOWED=NO \
  clean build

# 4. Package an unsigned IPA (Payload/App.app).
APP="$DERIVED/Build/Products/$CONFIG-iphoneos/$SCHEME.app"
if [[ ! -d "$APP" ]]; then
  echo "!! built app not found at $APP" >&2
  exit 1
fi
mkdir -p "$ARTIFACTS"
STAGE="$(mktemp -d)/Payload"
mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ditto -c -k --sequesterRsrc --keepParent "$STAGE" "$ARTIFACTS/$SCHEME.ipa"
rm -rf "$(dirname "$STAGE")"

echo "==> Done: $ARTIFACTS/$SCHEME.ipa"