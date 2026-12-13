# Deadbolt for Android

Minimal dark Android client for the Deadbolt v2 mobile core. Kotlin + Jetpack
Compose, one screen per phase: onboarding (Create vault or Join existing
vault), unlock, then a four-tab shell (Items, Devices, Approvals, Settings)
under the vault switcher (the vaults, New vault…, Join a vault…).

Pairing is one way (`deadbolt/pair/4`): Devices › Add device shows the
vault's four words and their QR code; the new device types them or scans the
QR code (Google's code scanner, or a desktop's `dbjoin1:` QR invite). Settings
starts with the selected vault (name, Leave vault… / Delete vault…).

## Importing codes and passkeys

Select the destination vault, then open **Settings → Import passwords, codes & passkeys**.

- **Transfer passkeys** or **Transfer verification codes** opens Android's provider picker for just that type. The source has to participate, offer that type, and approve the transfer. CSV password exports do not move passkeys. A provider may decline a custom build or omit some accounts. Keep the source available; add another passkey through a site's own settings where needed.
- **Scan transfer QR** takes Google Authenticator v1 transfer pages from another device in any order. Scan every page of one transfer before reviewing. This is not the camera flow for a nearby-device passkey sign-in. No screenshots, saved images, clipboard, file import or URL handlers are used for these QR codes. Closing the sheet abandons a partial scan.
- Review each row. Only a unique matching login title and account can receive a code automatically on confirmation. Use **Choose** to pick a different login or keep a separate code-only entry. Existing codes are never replaced by this flow; the mobile core rechecks the target under the session lock. Keep an eye on unsupported entries, including counter-based codes, and on any failed imports. Existing passkeys are matched by RP and credential ID. P-256 passkeys can include CXF `hmacCredentials` (HMAC-SHA-256 with both 32-byte keys). These appear as **New passkey with encryption**. Empty attachment placeholders are accepted. Nonempty blobs, inconsistent size claims, incomplete keys, payment credentials and unknown formats are not downgraded to signing-only. The review counts each rejected entry once and lists all applicable reasons, so reason counts may overlap.

The system transfer uses AndroidX Provider Events and FIDO CXF 1.0. `TransferRoundTripTest` exercises synthetic QR and provider fixtures with a disposable vault, including independent verification of both a signature and two WebAuthn PRF outputs after repacking. The test does not imply a given provider supports export.

## Layout

- `app/src/main/java/uniffi/deadbolt_mobile/` — generated UniFFI Kotlin bindings (do not edit; regenerate).
- `app/src/main/jniLibs/arm64-v8a/libdeadbolt_mobile.so` — release mobile core.
- `app/src/main/java/com/anomaly/deadbolt/crypto/BiometricKeyStore.kt` — Android Keystore AES-256-GCM wrapping of the biometric slot key.
- `.../service/IrohReachabilityService.kt` — dataSync foreground service keeping iroh reachable.
- `.../state/VaultController.kt` — single StateFlow state holder; all FFI calls on Dispatchers.IO.
- `.../ui/` — Compose screens: onboarding, unlock, shell, items, devices, approvals, settings.
- `build-apk.sh` — reproducible signed release build + `dist/` download page.

## Build

```sh
source ~/android-toolchain/env.sh
cd android
./build-apk.sh                # builds the Rust core too
SKIP_RUST=1 ./build-apk.sh    # reuse target/aarch64-linux-android/release/libdeadbolt_mobile.so
DEBUG=1 ./build-apk.sh        # debug APK + unit tests (app/src/test), no signing
```

Outputs:

- `app/build/outputs/apk/release/app-release.apk` — signed release.
- `dist/deadbolt-android.apk` + `.sha256` + `index.html`.

The release cdylib is built with `strip = true`, so the bindings are generated
from the unstripped `.rlib`. UniFFI 0.32.2 emits a Rust error variant field
named `message` that collides with `Throwable.message` in Kotlin 2.0;
`build-apk.sh` deterministically renames it to `detail` and rewires the
generated converter. Remove that step once the toolchain is upgraded.

## Serve on the LAN

```sh
nohup python3 -m http.server 8787 --bind 0.0.0.0 \
  --directory "$HOME/work/deadbolt/android/dist" >/tmp/deadbolt-apk-http.log 2>&1 </dev/null &
```

Open `http://<lan-ip>:8787/` on the phone and tap Download APK.

## Notes

- Release is `isMinifyEnabled = false`: JNA + UniFFI reflection and native
  callbacks must never be stripped.
- Releases are `arm64-v8a` only. `build-apk.sh` links the Rust `.so` with
  `-Wl,-z,max-page-size=16384` so every `LOAD` segment is 16 KB aligned for
  Android 15+ 16 KB-page devices. Both builds run `python3 check-pages.py APK`
  on the finished package. This also checks third-party libraries: a correctly
  aligned APK and `LOAD` can still share a page between `GNU_RELRO` and
  writable data, as JNA 5.15.0 did on arm64.
- `dataSync` foreground services are time-limited on Android 15 (targetSdk 35).
- The local signing keystore (`deadbolt-release.jks`) and `keystore.properties`
  are machine-local and gitignored.

## Passkey tests

Use Android 14+ with the `.debug` build. To include an x86_64 emulator as
well as an arm64 device, stage the two extra libraries **before** running
`DEBUG=1 ./build-apk.sh`. From `android/` on a Linux x86_64 build host:

```sh
rustup target add x86_64-linux-android
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CC_x86_64_linux_android="$bin/x86_64-linux-android26-clang"
export CXX_x86_64_linux_android="$bin/x86_64-linux-android26-clang++"
export AR_x86_64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$CC_x86_64_linux_android"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS='-C link-arg=-Wl,-z,max-page-size=16384'
mkdir -p app/src/debug/jniLibs/x86_64
for lib in mobile viewer; do
  cargo build --locked --release --target x86_64-linux-android -p "deadbolt-$lib"
  cp "../target/x86_64-linux-android/release/libdeadbolt_$lib.so" app/src/debug/jniLibs/x86_64/
done
DEBUG=1 ./build-apk.sh
gradle :app:connectedDebugAndroidTest
```

The device tests use a throwaway vault, not the installed user's vault. They
check service discovery, caller identity and registration through assertion,
including independent ECDSA verification. They also check immediate read-back
across two vaults, transport hints, the installed Play services signer (when
visible), and decoding synthetic pairing and OTP QR images. The tests do not
use a camera or a second device. By default they run offline. To also
exercise live Digital Asset Links, serve a statement for `com.anomaly.deadbolt.debug`
and its debug signing certificate on a test domain you control, then pass
`-Pandroid.testInstrumentationRunnerArguments.passkeyTestRp=<domain>` to Gradle.

The tests do not automate system UI. For an interactive smoke test, follow
[setup](../docs/android.md#passkeys-android-14), register a disposable account in
a Credential Manager client, then sign in with and without an allow list. Check
that cancel returns to the caller, a duplicate exclusion is rejected and an
unrelated RP never offers the account. Start with the vault locked and create
then immediately use a passkey without switching to Deadbolt. Verify the main
app is still locked. Repeat with a browser that uses Credential Manager.
On Android 15+ with biometric unlock enabled, a single vault and one matching
account, check that one fingerprint in the system picker completes each action
without opening the main app, prompting again or showing a redundant choice.
With several matching accounts, verify that a chooser appears after the
fingerprint and cancellation returns no credential.

Test nearby sign-in separately: register a disposable passkey only in Deadbolt
on the phone. On a computer without that passkey, select the option to use a
phone, with Bluetooth enabled on both devices. Scan the QR with the phone's
system camera. Confirm that Android offers **Deadbolt**, that selecting it and
verifying the biometric signs in to the same test account on the computer, and
that cancelling leaves the computer signed out. A local browser sign-in or
successful scan alone does not test this path.
