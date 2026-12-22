# MimeReader

A Swift reader for MIME messages: email as [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) and the MIME RFCs define it. It reads .eml files, and the MIME content that Outlook keeps inside .msg files for signed messages. It can also write messages.

It reads what it can of damaged input rather than failing, as mail readers do, and lists what it worked around in `issues` for forensic use. Reading is fast: all parts share one copy of the input, and bodies are decoded only when asked for.

## Installation

```swift
.package(url: "https://github.com/hughbe/MimeReader", from: "1.0.0")
```

## Usage

```swift
import MimeReader

let message = MimeEntity(data: try Data(contentsOf: url))

message.subject       // Encoded words decoded
message.date
message.textBody      // The first text/plain part that isn't an attachment
message.htmlBody      // The first text/html part that isn't an attachment

for attachment in message.attachments {
    print(attachment.filename ?? "-", attachment.contentType.mimeType, attachment.decodedBody.count)
}

// The inline image an HTML body refers to, by "cid:" URL or by Content-Location (as in .mht files).
let image = message.part(contentId: "cid:image001.png@01D2951D.C5191030")
let logo = message.part(url: "images/logo.png", baseURL: message.htmlBodyPart?.baseURL)

// A forwarded message.
let forwarded = message.attachments.first?.embeddedMessage
```

### Addresses

From, To, Cc and the other address fields are read as [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322#section-3.4) address lists, with names decoded:

```swift
for recipient in message.to + message.cc {
    print(recipient.name ?? "-", recipient.address ?? "-", recipient.group ?? "")
}

message.from.first?.description   // "Jane Doé <jane@example.com>"
message.sender                    // Who sent it for the author, if anyone
message.addresses("Resent-To")    // Any address field, by name

// Or a field's value as written.
MailAddress.parseList(#""Smith, Bob" <bob@example.org>, carol@example.org (Carol Jones)"#)
```

It reads the forms real mail uses as well as the strict grammar: names quoted around commas, [RFC 2047](https://www.rfc-editor.org/rfc/rfc2047) encoded words (even inside quotes), the old `address (Name)` form, comments, groups such as `Legal: a@example.org, b@example.org;`, obsolete source routes, and names with no address.

### Files in the text

Before MIME, mail programs and Usenet wrote files into the message text with uuencode, between a `begin 644 name` line and an `end` line. `textBodyAndUUEncodedFiles` gives those files and the text without them:

```swift
if let (text, files) = message.textBodyAndUUEncodedFiles {
    for file in files {
        print(file.name, file.mode, file.data.count)   // "photo.gif", "644", 21754
    }
}

// Or any text.
let (text, files) = UUEncodedFile.extract(from: body)
```

The base64 form that `uuencode -m` writes, from `begin-base64` to `====`, is read too. Lines that lost their trailing spaces in transit are read as if the spaces were there. A block with no `end` line stays in the text.

### Signed messages

```swift
if let signed = message.signed {
    signed.content        // What the reader shows: message.textBody and friends already look inside it
    signed.signature      // application/pkcs7-signature (S/MIME) or application/pgp-signature (PGP/MIME)
    signed.protocol       // The signature's media type
    signed.micalg         // The hash algorithm
    signed.signedData     // The exact bytes the signature covers
}
```

An opaque-signed S/MIME message (application/pkcs7-mime with smime-type=signed-data) has its content inside CMS SignedData. `opaqueSigned` reads it, with a small BER reader:

```swift
if let opaque = message.opaqueSigned {
    opaque.content?.htmlBody               // The signed MIME entity
    opaque.signedData.digestAlgorithms     // OBJECT IDENTIFIERs, such as "2.16.840.1.101.3.4.2.1" (SHA-256)
    opaque.signedData.certificates         // DER
    opaque.signedData.signers.first?.signature
}

// Or from a .p7m file.
let opaque = MimeOpaqueSigned(cms: try Data(contentsOf: p7mURL))
let kind = CmsContentInfo(data: try Data(contentsOf: p7mURL))?.kind   // .signedData, .envelopedData, ...
```

MimeReader does not verify signatures or certificates. It reads what a verifier needs from each signer:

```swift
let signer = signedData.signers[0]
signedData.certificate(for: signer)   // The signer's certificate, as DER
signer.signedAttributes               // What the signature covers, when present (DER, with the SET OF tag)
signer.messageDigest                  // The content's digest, from the signed attributes
signer.signingTime
signer.signatureAlgorithmIdentifier   // With its parameters, such as RSASSA-PSS's hash
```

### Encrypted messages

`dkimSignatures` reads a message's DKIM-Signature fields. `signedBody(of:)` gives the bytes whose hash the field contains, so the body can be checked without a network connection:

```swift
import CryptoKit

for signature in message.dkimSignatures where signature.hashAlgorithm == .sha256 {
    guard let body = signature.signedBody(of: message) else { continue }
    print(signature.domain ?? "", Data(SHA256.hash(data: body)) == signature.bodyHash)
}
```

A matching hash shows that the body is the one the field describes, not that the domain signed it. To check that, use the signature and the domain's public key, which is in DNS. This library doesn't make DNS queries. `publicKeyName` is the name of the TXT record to look up, `DkimPublicKey` reads the record, and `signedHeader(of:)` gives the bytes that were signed:

```swift
import Security

if let key = DkimPublicKey(record: txtRecord), key.allows(signature), let rsaPublicKey = key.rsaPublicKey,
   let header = signature.signedHeader(of: message), let value = signature.signature,
   let publicKey = SecKeyCreateWithData(rsaPublicKey as CFData, [
       kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic,
   ] as CFDictionary, nil) {
    // For a=rsa-sha256
    let isValid = SecKeyVerifySignature(publicKey, .rsaSignatureMessagePKCS1v15SHA256, header as CFData, value as CFData, nil)
}
```

For `a=ed25519-sha256`, the key is `key.data`, and the signature is of the SHA-256 hash of the header. A valid signature covers the body only if the body's hash matches too.

An encrypted S/MIME message (application/pkcs7-mime with smime-type=enveloped-data or authEnveloped-data) holds CMS EnvelopedData or AuthEnvelopedData. `envelopedData` reads its structure, so a program with the recipient's private key can decrypt it:

```swift
if let envelope = message.envelopedData {
    envelope.contentEncryptionAlgorithm     // Such as AES-256-CBC, with initializationVector, or AES-GCM, with gcmParameters
    envelope.encryptedContent
    envelope.mac                            // AES-GCM's authentication tag, for AuthEnvelopedData
    for recipient in envelope.recipients {
        switch recipient {
        case let .keyTransport(info):       // RSA: info.encryptedKey, info.keyEncryptionAlgorithm (PKCS #1 v1.5 or OAEP)
            info.recipient.matches(certificate: certificateDER)
        case let .keyAgreement(info):       // Elliptic curve Diffie-Hellman: info.originatorPublicKey, info.encryptedKeys
            break
        case .other:
            break
        }
    }
}
```

MimeReader doesn't decrypt anything. Decrypt the content-encryption key with the private key, decrypt `encryptedContent` with it, and read the result with `MimeEntity(data:)`.

### Writing messages

`MimePart` describes a message or one of its parts, and `messageData()` gives the bytes of an .eml file:

```swift
let body = MimePart(alternatives: [.text("Hello"), .html("<p>Hello</p>")])
var message = MimePart(mixed: [body, .attachment(pdf, name: "Report.pdf", type: "application/pdf")])
message.headers = [
    MimeHeader(name: "From", addresses: [MailAddress(name: "Anna Smith", address: "anna@example.com")]),
    MimeHeader(name: "Subject", text: "Quarterly report"),
    MimeHeader(name: "Date", date: Date()),
]
try message.messageData().write(to: url)
```

The writer chooses each part's transfer encoding, charset and boundary. Text in header fields that isn't ASCII is written as encoded words, and line breaks in a value can't start a new field. The same message always gives the same bytes.

To keep a signature valid, write the signed entity's original bytes with `MimePart.Content.entity(_:)`. The writer doesn't sign or encrypt.

### Low-level access

Every entity has its `headers` in order (`rawValue` as written, `value` decoded), its `parts`, its `sourceRange` and `bodyRange` in the input, its `source` and still-encoded `body` bytes, a multipart body's `preamble` and `epilogue`, and the `issues` found reading it (`allIssues` includes its parts).

## What it implements

| | |
|---|---|
| [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) | Header fields and unfolding, dates (with 4.3's obsolete forms), an mbox "From " line |
| [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045) | Content-Type, Content-Transfer-Encoding: base64 and quoted-printable |
| [RFC 2046](https://www.rfc-editor.org/rfc/rfc2046) | Multipart bodies, preamble and epilogue, multipart/digest, message/rfc822 |
| [RFC 2047](https://www.rfc-editor.org/rfc/rfc2047) | Encoded words in headers, including characters split across words |
| [RFC 2183](https://www.rfc-editor.org/rfc/rfc2183) | Content-Disposition |
| [RFC 2231](https://www.rfc-editor.org/rfc/rfc2231) | Parameter continuations, charsets and %-escapes |
| [RFC 2392](https://www.rfc-editor.org/rfc/rfc2392) | "cid:" URLs |
| [RFC 2557](https://www.rfc-editor.org/rfc/rfc2557) | Content-Location and Content-Base, with URLs resolved as [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) 5.2 does |
| [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652) | CMS ContentInfo, SignedData and EnvelopedData, for opaque-signed and encrypted S/MIME ([RFC 8551](https://www.rfc-editor.org/rfc/rfc8551) 3.3 and 3.5.2), read as BER ([X.690](https://www.itu.int/rec/T-REC-X.690)) |
| [RFC 5083](https://www.rfc-editor.org/rfc/rfc5083) | CMS AuthEnvelopedData, with AES-GCM parameters as [RFC 5084](https://www.rfc-editor.org/rfc/rfc5084) gives them |
| [RFC 5753](https://www.rfc-editor.org/rfc/rfc5753) | Key agreement recipients, as elliptic curve S/MIME uses them |
| [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) | DKIM-Signature fields, the canonical forms of the header and body (3.4), and public key records (3.6.1) |
| [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463) | Ed25519 keys for DKIM |
| [RFC 1847](https://www.rfc-editor.org/rfc/rfc1847) | multipart/signed, as [RFC 8551](https://www.rfc-editor.org/rfc/rfc8551) (S/MIME) and [RFC 3156](https://www.rfc-editor.org/rfc/rfc3156) (PGP/MIME) use it |
| [RFC 6532](https://www.rfc-editor.org/rfc/rfc6532) | UTF-8 in headers |
| [POSIX uuencode](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/uuencode.html) | Files written into the text, in the historical and base64 forms |

It is lenient where real messages need it: LF-only and CR line endings, unpadded base64, encoded words in parameters, unquoted filenames with spaces, and text in US-ASCII or ISO-8859-1 that is really Windows-1252.

Text in other charsets is decoded by [CodePages](https://github.com/hughbe/CodePages), so every platform gives the same text. A charset it doesn't decode, or bytes that aren't valid in their charset, are read as UTF-8 if they are valid UTF-8, and as Windows-1252 otherwise.

The clear-signed test messages come from [outlook-message-parser](https://github.com/bbottema/outlook-message-parser)'s test files, by way of [MsgReader](https://github.com/hughbe/MsgReader). The opaque-signed ones were made with OpenSSL and a throwaway self-signed certificate.
