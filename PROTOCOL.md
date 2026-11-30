# LANFILE/2

Transport is TCP over IPv4 with TLS 1.3 or later and mutual certificate authentication. TLS starts immediately after TCP connect. There is no negotiation with a plaintext predecessor. The receiver applies its optional exact source-address filter before TLS.

Each endpoint presents its local certificate and proves possession of the corresponding private key during the handshake. Each trusts only its configured peer PEM certificate and checks the resulting leaf certificate byte-for-byte. The sender additionally verifies the receiver's IP subject alternative name. OpenSSL verifies the certificate and its validity. After the exact pin matches, the receiver requires an explicit clientAuth EKU and the sender requires an explicit serverAuth EKU. Missing EKU and anyExtendedKeyUsage alone are insufficient. Identity contexts are configured without system trust roots. Application frames begin after successful verification.

| Order | From | TLS application data |
| --- | --- | --- |
| 1 | Receiver | ASCII `LANFILE/2` followed by one LF byte |
| 2 | Sender | File size as an unsigned 64-bit big-endian integer |
| 3 | Sender | Exactly the specified number of file bytes, possibly zero |
| 4 | Sender | SHA-256 of those bytes, 32 raw bytes |
| 5 | Receiver | Two ASCII bytes `OK` followed by the same 32-byte digest |

A frame may span TLS records and TCP segments. The implementation streams file contents in blocks of at most 65,536 bytes. Filenames and paths are local to each endpoint. Both endpoints use TLS record integrity. The application digest permits an independent check against the saved file. Cancellation, network failures, invalid frames, oversize inputs and digest mismatch close the connection. An unauthenticated connection consumes at most three seconds of the receiver's 120-second acceptance window. Authenticated framing errors end the one-shot session.

A successful receipt follows checksum verification, a successful flush and close of the staged file, application of Windows ZoneId 3 and no-clobber publication. Losing the receipt leaves the sender uncertain whether publication occurred. Reconcile with the receiver before retrying. A sender cannot remotely select the destination pathname, remove an existing file or trigger execution.

## Separate raw TCP sender mode

The operator explicitly selects this mode and provides a literal local IPv4 address and TCP port. The sender writes only the selected file's bytes on a single connection. An empty file produces zero application bytes. There is no TLS handshake, greeting, length, filename, checksum, mode negotiation or retry.

After local submission, the sender calls `shutdown(SHUT_WR)` to signal EOF. It keeps the read side open, discards unsolicited bytes in a bounded buffer, and closes the socket after receiving peer EOF. This avoids an abortive close with unread input on Windows. The peer can simply close its write side and need not send any application data. The sender never parses inbound bytes as a receipt.

Cancellation, a reset, an inactivity timeout or the overall deadline interrupt shutdown. Inbound traffic cannot extend the overall deadline. The sender reports 100% only after orderly shutdown. The logged byte count and SHA-256 describe local submission. Even peer EOF cannot establish that the other application read, saved, verified or executed the file. The included receiver accepts only authenticated LANFILE/2 connections.
