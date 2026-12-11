# cardscope: requirements (draft)

"cardscope" is a placeholder name.

## Purpose

A personal Android tool for looking inside a smart card or certificate: which
certificates it holds, which fields they have, and how they are encoded (tag,
length, byte offset), so that circuit design and notes rest on what a real
card contains.

User: me only. Not published to an app store.

"Generic" means two things. The tool is a read-only NFC tool made of **reading
features**: the certificate viewer is the first, and another thing to read over
NFC can be added later as its own feature. And the certificate viewer knows
nothing about a particular issuer: each kind of card is a separate **card
profile**. The first profile is the
Taiwan citizen certificate (MOICA 自然人憑證), second generation.

## Must

**Features**

- F1. A new reading feature (not only a new card profile) is added without
  reworking the rest: it brings its own reading logic and screens and is added
  to one list.
- F2. A feature reaches a tag only through read-only handles; none gets a way to
  send arbitrary bytes. S1 to S4 hold for every feature.
- F3. The first version holds the certificate viewer only.

**Reading**

- R1. Read a card over NFC (ISO-DEP) when it is tapped, using a card profile.
- R2. A profile states the application to select and the commands that list and
  read the certificates. Adding a card type adds a profile and leaves the viewer
  unchanged.
- R3. For a card no profile matches, say so and show only what the tap itself
  returns (technology type, ATS or ATQB). Do not probe it with guessed commands.
- R4. Open a certificate file (DER or PEM) and show it the same way, without a
  card.

**Viewing**

- V1. Show each certificate as a tree of ASN.1 elements: field name or OID, tag,
  string or number type, header length, content length, offset from the start.
- V2. Name the usual X.509 fields: version, serial, signature algorithm, issuer,
  validity, subject, public key, extensions, signature.
- V3. Show the raw bytes of a selected element.
- V4. Unknown OIDs and extensions are shown as they are, never dropped.
- V5. Search the fields by name, type, value or number of bytes. A masked value
  is not searched until it is revealed. Each field shows its number of bytes.

**Safety**

- S1. Read-only. Commands are limited to an allowlist (SELECT, READ BINARY,
  GET DATA and whatever else a profile needs to read), enforced in one place
  that every command passes through.
- S2. No PIN: no PIN field, no VERIFY command, no signing.
- S3. No internet permission.
- S4. Nothing from a card is saved or logged unless I export it.
- S5. Values are **masked by default**. Only structure and a short list of
  non-personal values (algorithm identifiers, issuer name, key usage, public
  exponent) show in clear. Everything else, including subject, serial number, public key and
  signature, is revealed only by a deliberate action, and masked again when the
  app leaves the foreground.

**Export**

- E1. Export a masked structure report (text or JSON) that is safe to paste into
  notes or a chat.
- E2. Export the DER certificate, after a warning that it identifies me.
- E3. Export a fixture template: JSON that a program can use to build a fake
  certificate with the same shape, shown on screen before it is saved.
  - Every element: tag, class, constructed flag, header and content length, its
    children in order (DER wrapped in an OCTET STRING or BIT STRING included),
    and the unused bits of a bit string.
  - In clear: version, OIDs, critical flags, algorithms, issuer name, key usage, extended
    key usage, basic constraints, public exponent, modulus size in bits.
  - Anything else is hidden and only described: byte length, character count and
    character classes (digits, Latin, CJK, other); for the validity, the time
    type and the span in whole years. Nothing is assumed to be harmless.
  - A template of a real card is never committed to this repository.

## Should

- Compare two certificates field by field (signing against encryption, or G2
  against G3).
- Show the offsets and lengths a circuit would care about in one table: the
  to-be-signed part, subject, serial, validity, key usage, public key modulus.
- Block screenshots while values are revealed.

## Not doing

- Signing, PIN change or unblock, writing to a card.
- First-generation MOICA cards.
- iOS, a web version (a web page cannot send smart card commands), publishing.
- Checking revocation or validating a certificate chain.

## Done when

1. Tapping my card lists its certificates without asking for a PIN.
2. For one certificate, the offsets and lengths match
   `openssl asn1parse -inform der -in cert.cer -i` on the exported file.
3. The masked report contains no name, serial number, key or signature bytes.
4. Tests cover the command allowlist, the parser and the masking, using made-up
   certificates only.
5. The built app's manifest has no internet permission.

## Starting points

- Commands for the MOICA profile: `app/src/main/kotlin/tw/iamreal/app/card/` in
  `iamreal` (`NfcCard.kt`, `GpkiCard.kt`) and its `android/docs/card-reading.md`,
  which says certificates are read without a PIN, before the secure channel.
  Not yet tried with this tool.
- `GpkiCard.kt` comes from an Apache-2.0 project (see its file header and
  `NOTICE`); keep the attribution if code is copied.

## Assumed in the first version

- Name "cardscope", a folder and a public repository of its own.
- Interface in English.
- Android 10 (API 29) or later.

## Open questions

- Which other cards or files should the second profile cover?
