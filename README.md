# MimeReader

A Swift reader for MIME messages: email as [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) and the MIME RFCs define it. It reads .eml files, and the MIME content that Outlook keeps inside .msg files for signed messages.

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

// The inline image an HTML body refers to with <img src="cid:...">.
let image = message.part(contentId: "cid:image001.png@01D2951D.C5191030")

// A forwarded message.
let forwarded = message.attachments.first?.embeddedMessage
```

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

MimeReader does not verify signatures, or decrypt encrypted messages (application/pkcs7-mime), whose content is binary CMS data.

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
| [RFC 1847](https://www.rfc-editor.org/rfc/rfc1847) | multipart/signed, as [RFC 8551](https://www.rfc-editor.org/rfc/rfc8551) (S/MIME) and [RFC 3156](https://www.rfc-editor.org/rfc/rfc3156) (PGP/MIME) use it |
| [RFC 6532](https://www.rfc-editor.org/rfc/rfc6532) | UTF-8 in headers |

It is lenient where real messages need it: LF-only and CR line endings, unpadded base64, encoded words in parameters, unquoted filenames with spaces, and text in US-ASCII or ISO-8859-1 that is really Windows-1252. Charsets that Foundation does not know are read as UTF-8, or Windows-1252 if they are not valid UTF-8.

The signed test messages come from [outlook-message-parser](https://github.com/bbottema/outlook-message-parser)'s test files, by way of [MsgReader](https://github.com/hughbe/MsgReader).
