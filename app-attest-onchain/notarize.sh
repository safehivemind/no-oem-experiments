#!/bin/bash
# notarize.sh PROFILE_UUID  ->  notary/notarized/CheckIn.app (from build/CheckIn.app, signed Developer ID by build.sh)
# Wraps the app in an xcarchive and lets Xcode's account upload it (developer-id, manual signing, this profile),
# then exports the stapled app once Apple has notarized it. The export re-signs: slots -2 and -5 change, while the
# executable, entitlements, Info.plist and CodeResources stay as build.sh made them.
set -euo pipefail
cd "$(dirname "$0")"
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
team=$(codesign -dv build/CheckIn.app 2>&1 | sed -n 's/^TeamIdentifier=//p')
bundle=$(plutil -extract CFBundleIdentifier raw build/CheckIn.app/Contents/Info.plist)
rm -rf notary && mkdir -p notary/CheckIn.xcarchive/Products/Applications
cp -R build/CheckIn.app notary/CheckIn.xcarchive/Products/Applications/
cat > notary/CheckIn.xcarchive/Info.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>ApplicationProperties</key><dict>
<key>ApplicationPath</key><string>Applications/CheckIn.app</string>
<key>Architectures</key><array><string>arm64</string></array>
<key>CFBundleIdentifier</key><string>$bundle</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>SigningIdentity</key><string>$(codesign -d --verbose=2 build/CheckIn.app 2>&1 | sed -n 's/^Authority=//p' | head -1)</string>
<key>Team</key><string>$team</string>
</dict>
<key>ArchiveVersion</key><integer>2</integer>
<key>CreationDate</key><date>$(date -u +%Y-%m-%dT%H:%M:%SZ)</date>
<key>Name</key><string>CheckIn</string>
<key>SchemeName</key><string>CheckIn</string>
</dict></plist>
PLIST
cat > notary/export-options.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>destination</key><string>upload</string>
<key>manageAppVersionAndBuildNumber</key><false/>
<key>method</key><string>developer-id</string>
<key>provisioningProfiles</key><dict><key>$bundle</key><string>$1</string></dict>
<key>signingStyle</key><string>manual</string>
<key>stripSwiftSymbols</key><false/>
<key>teamID</key><string>$team</string>
</dict></plist>
PLIST
xcodebuild -exportArchive -archivePath notary/CheckIn.xcarchive -exportOptionsPlist notary/export-options.plist -exportPath notary/upload > notary/submission.log 2>&1
until xcodebuild -exportNotarizedApp -archivePath notary/CheckIn.xcarchive -exportPath notary/notarized > notary/export-notarized.log 2>&1; do
  grep -q "is processing" notary/export-notarized.log || { cat notary/export-notarized.log; exit 1; }
  sleep 30
done
xcrun stapler validate notary/notarized/CheckIn.app
python3 tools/cd_args.py notary/notarized/CheckIn.app > notary/cd-args.json
grep cdhash notary/cd-args.json
