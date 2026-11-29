# Android TLS verifier Java inputs

These two JARs are DEX inputs when the native Helios library is included in
the supervisor APK. `rustls-platform-verifier` 0.7.0 requires its matching
Android component and a Kotlin runtime for the execution RPC TLS client.

| File | Origin | SHA-256 |
| --- | --- | --- |
| `rustls-platform-verifier-android-0.1.1.jar` | `classes.jar` extracted from the `rustls-platform-verifier-android` 0.1.1 crate's bundled AAR | `d63c9049ec8d19ab63c612decc932dc859d42e59af3917b65595dee26eb1a367` |
| `kotlin-stdlib-2.0.21.jar` | Maven Central `org.jetbrains.kotlin:kotlin-stdlib:2.0.21` | `f31cc53f105a7e48c093683bbd5437561d1233920513774b470805641bedbc09` |

The Android native crate is pinned by `Cargo.lock`; changing any JAR, crate,
checkpoint, RPC transport or compiler changes the measured APK and requires a
new image and evidence capture.
