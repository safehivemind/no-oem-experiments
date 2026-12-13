#!/bin/bash
# build.sh IDENTITY PROFILE TEAM BUNDLE_ID [EXECUTABLE]  ->  build/Guestbook.app
# Compiles App.swift, or with EXECUTABLE re-signs an existing build's executable unchanged.
# Every copy (Apple Development, Developer ID, a re-signer's) gets the same Info.plist apart from
# the bundle ID, and no sealed file but the profile: CDRegistry pins both files by template.
set -euo pipefail
cd "$(dirname "$0")"
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
identity=$1 profile=$2 team=$3 bundle=$4
app=build/Guestbook.app
rm -rf build && mkdir -p "$app/Contents/MacOS"
if [ $# -ge 5 ]; then cp "$5" "$app/Contents/MacOS/guestbook"; else ./compile.sh; fi
cp "$profile" "$app/Contents/embedded.provisionprofile"
# Written in plutil's own serialization (sorted keys, tabs), so `plutil -replace CFBundleIdentifier`
# and text substitution give the same bytes.
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>guestbook</string>
	<key>CFBundleIdentifier</key>
	<string>$bundle</string>
	<key>CFBundleName</key>
	<string>Guestbook</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>27.0</string>
</dict>
</plist>
PLIST
plutil -convert xml1 -o - "$app/Contents/Info.plist" | cmp - "$app/Contents/Info.plist"
cat > build/entitlements.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.application-identifier</key><string>$team.$bundle</string>
<key>com.apple.developer.team-identifier</key><string>$team</string>
<key>com.apple.developer.devicecheck.app-attest-opt-in</key><array><string>CDhash</string></array>
<key>keychain-access-groups</key><array><string>$team.*</string></array>
</dict></plist>
PLIST
codesign --force --options runtime --timestamp --sign "$identity" ${KEYCHAIN:+--keychain "$KEYCHAIN"} --entitlements build/entitlements.plist --generate-entitlement-der "$app"
codesign --verify --strict "$app"
python3 tools/cd_args.py "$app" > build/cd-args.json
grep cdhash build/cd-args.json
