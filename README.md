# cardscope

A personal, read-only Android tool for looking inside what can be read over NFC. Its one feature so
far shows the certificates on a card (first profile: Taiwan 自然人憑證, second generation) and in
DER or PEM files: every ASN.1 element with its tag, lengths and offset. See REQUIREMENTS.md.

**Tried so far:** listing the certificates of one real card on one phone. The offsets have not been compared with
`openssl` on a real certificate, and the fixture template has not been tried on a phone.

"Export fixture template" gives the shape of a certificate as JSON, for building a fake one: lengths and layout,
with personal values described and not copied (see E3 in REQUIREMENTS.md). Do not commit one made from a real card.

- No PIN, no signing, nothing written to a card. Every command passes one allowlist
  (`core/.../nfc/ReadOnlyCard.kt`).
- No internet permission; the build fails if the app asks for any permission but NFC.
- Values are masked until you reveal them. The report ("Copy report" / "Save report") is always masked.
  It still shows lengths, which tell for example how long your name is.
- Nothing from a card is stored or logged unless you export it.

## Layout

| Where | What |
|---|---|
| `core/` | Plain Kotlin, tested without a phone: DER parser, X.509 names and masking, reports, card profiles, the card commands |
| `app/` | The Android shell (reader mode, file pickers) and each feature's screens |

**A new card for the certificate viewer:** implement `CardProfile` (`core/.../cards/`) and add it to `profiles`.

**A new reading feature:** implement `Feature` (`app/.../Feature.kt`), with its logic in `core/`, and add it to
`features`. The app shows a picker once there are two. A feature gets a `TappedTag`, not the phone's raw tag:
to read something new (NDEF, say), add a read-only handle to `TappedTag` and implement it in `AndroidTag.kt`.

## Build and test on this Mac

JDK 21 and an Android SDK with platform 36 are needed.

```bash
export JAVA_HOME=/opt/homebrew/opt/openjdk@21
```

```bash
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools
```

```bash
./gradlew :core:test :app:assembleDebug
```

The debug APK is `app/build/outputs/apk/debug/app-debug.apk`. It installs as a separate app next to the
release build.

## Put it on GitHub (once)

Run these yourself, one at a time.

```bash
cd ~/projects/repos/cardscope
```

```bash
git init -b main
```

```bash
git add -A
```

```bash
git commit -m 'Add cardscope, a read-only NFC certificate viewer' -m 'Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>'
```

```bash
gh repo create cardscope --public --source=. --remote=origin
```

Create the signing key. It asks for a password (at least 6 characters); keep the password and a copy of the
file somewhere safe. Android only installs an update signed with the same key.

```bash
/opt/homebrew/opt/openjdk@21/bin/keytool -genkeypair -keystore ~/cardscope-release.p12 -storetype PKCS12 -alias cardscope -keyalg RSA -keysize 4096 -validity 36500 -dname 'CN=cardscope'
```

Give GitHub Actions the key and the password (the second command prompts for it).

```bash
base64 -i ~/cardscope-release.p12 | gh secret set KEYSTORE_BASE64
```

```bash
gh secret set KEYSTORE_PASSWORD
```

```bash
git push -u origin main
```

```bash
gh run watch
```

## Install on the phone

The APK is a **Release asset** (not a workflow artifact, which arrives zipped and expires).

1. On the phone, open <https://github.com/ChihChengLiang/cardscope/releases> in the browser. No sign-in is needed.
2. Download `cardscope-<number>.apk` from the newest release.
3. Open it. Android asks to allow installing apps from this browser: allow it, install, then turn that off again.
4. Turn NFC on, open cardscope, hold the card flat against the back of the phone and move it slowly until it reads.

To update, install a newer release the same way. It installs over the old one.

## First try with a real card

1. Tap the card: the certificates should be listed, with no PIN asked.
2. Check offsets: "Export DER" to your Mac (not through a cloud folder), then compare "Circuit table" with
   `openssl asn1parse -inform der -in certificate.der -i`. Delete the file afterwards.
3. "Copy report" and read it through before pasting it anywhere.

## Attribution

The MOICA card commands are adapted from an Apache-2.0 project: see NOTICE.
