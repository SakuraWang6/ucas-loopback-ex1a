#!/bin/sh
set -eu

source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_dir=${1:-"$source_dir/.build"}
app="$output_dir/LoopbackScope.app"
mkdir -p "$app/Contents/MacOS" "$output_dir/module-cache"

xcrun swiftc -swift-version 5 -O -module-cache-path "$output_dir/module-cache" \
    -I "$source_dir/CLibpcap" \
    "$source_dir/Packet.swift" "$source_dir/Capture.swift" \
    "$source_dir/DemoTraffic.swift" "$source_dir/Interface.swift" \
    "$source_dir/DecoderRegression.swift" "$source_dir/SelfTest.swift" "$source_dir/main.swift" \
    -o "$app/Contents/MacOS/LoopbackScope"

cp "$source_dir/Info.plist" "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign - "$app"
printf '%s\n' "$app"
