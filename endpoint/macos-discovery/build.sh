#!/bin/sh
set -eu

repository=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
output=${1:?usage: build.sh output-directory}
mkdir -p "$output"
output=$(CDPATH='' cd -- "$output" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
app="$work/赤翎端侧采集.app"
contents="$app/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources"
sdk=$(xcrun --sdk macosx --show-sdk-path)
for arch in arm64 x86_64; do
    goarch=$arch
    if [ "$arch" = x86_64 ]; then goarch=amd64; fi
    xcrun swiftc -O -target "$arch-apple-macos14.0" -sdk "$sdk" -o "$work/app-$arch" \
      "$repository/endpoint/macos-discovery/main.swift"
    (cd "$repository/backend" && CGO_ENABLED=0 GOOS=darwin GOARCH="$goarch" \
      go build -trimpath -o "$work/collector-$arch" ./cmd/endpoint-agent)
done
xcrun lipo -create "$work/app-arm64" "$work/app-x86_64" -output "$contents/MacOS/ScarletEndpointDiscovery"
xcrun lipo -create "$work/collector-arm64" "$work/collector-x86_64" -output "$contents/Resources/scarlet-endpoint-agent"
cp "$repository/endpoint/macos-discovery/Info.plist" "$contents/Info.plist"
cp "$repository/web/src/assets/security-shield-masthead-light.webp" "$contents/Resources/hero-light.webp"
cp "$repository/web/src/assets/security-shield-masthead.webp" "$contents/Resources/hero-dark.webp"
identity=${SCARLET_MAC_SIGNING_IDENTITY:--}
codesign --force --sign "$identity" "$contents/Resources/scarlet-endpoint-agent"
codesign --force --sign "$identity" "$app"
codesign --verify --strict --deep "$app"
mkdir -p "$work/stage"
ditto --norsrc --noextattr "$app" "$work/stage/赤翎端侧采集.app"
ditto --norsrc --noextattr -c -k --keepParent "$app" "$work/scarlet-macos-discovery.zip"
ditto --norsrc --noextattr -x -k "$work/scarlet-macos-discovery.zip" "$work/verification"
codesign --verify --strict --deep "$work/verification/赤翎端侧采集.app"
version=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$contents/Info.plist")
pkgbuild --root "$work/stage" --install-location /Applications --identifier com.scarletplume.endpoint-discovery \
  --version "$version" "$work/scarlet-macos-discovery.pkg"
mv "$work/scarlet-macos-discovery.zip" "$work/scarlet-macos-discovery.pkg" "$output/"
