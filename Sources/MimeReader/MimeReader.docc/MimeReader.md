# ``MimeReader``

Read MIME messages: .eml files, and the MIME content inside signed .msg files.

## Overview

``MimeEntity`` reads a message as [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) and the MIME RFCs define it: its headers, its parts, their bodies and attachments.

```swift
let message = MimeEntity(data: try Data(contentsOf: url))
message.subject
message.htmlBody
for attachment in message.attachments {
    print(attachment.filename ?? "-", attachment.decodedBody.count)
}
```

It reads what it can of damaged input rather than failing, as mail readers do, and lists what it worked around in ``MimeEntity/issues``. All parts share one copy of the input, and bodies are decoded only when asked for.

## Topics

### Messages and parts

- ``MimeEntity``
- ``MimeHeader``
- ``MimeContentType``
- ``MimeContentDisposition``
- ``MimeIssue``

### Writing messages

- ``MimePart``

### Addresses

- ``MailAddress``

### Links between parts

- ``MimeURL``

### Signed and encrypted messages

- ``DkimSignature``
- ``DkimPublicKey``
- ``MimeSigned``
- ``MimeOpaqueSigned``
- ``CmsContentInfo``
- ``CmsSignedData``
- ``CmsSignerInfo``
