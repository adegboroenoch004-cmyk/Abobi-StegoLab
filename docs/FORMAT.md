
# ABOBI STEGOLAB INTEROPERABILITY FORMAT

## ASIF — Draft 0.1

Version: 0.1  
Project: Abobi StegoLab  
Format identifier: ABST

---

## 1. Introduction

ASIF is an open data format designed to allow
independent applications to extract and decrypt
messages embedded using Abobi StegoLab.

The format separates encryption from steganography.

This allows different applications to implement
their own compatible extraction systems.

## 2. Supported Carrier Format

Current implementation:

- PNG images
- RGB Least Significant Bit embedding

Future planned formats:

- BMP images
- WAV audio
- Other suitable media formats

## 3. Binary Envelope Structure

All integer values use big-endian byte order.

| Field | Size | Description |
|---|---:|---|
| Magic | 4 bytes | ABST |
| Version | 1 byte | Format version |
| KDF ID | 1 byte | PBKDF2-SHA-256 |
| Cipher ID | 1 byte | AES-256-GCM |
| Salt | 16 bytes | Random salt |
| Nonce | 12 bytes | Random nonce |
| Ciphertext Length | 4 bytes | Encrypted payload size |
| Ciphertext | Variable | Encrypted message and authentication tag |

Total fixed header size: 39 bytes.

## 4. Encryption Specification

Password-based encryption uses:

- Algorithm: AES-256-GCM
- Key size: 256 bits
- Key derivation: PBKDF2
- Hash: SHA-256
- Iterations: 310,000
- Salt: 16 random bytes
- Nonce: 12 random bytes
- Authentication tag: 128 bits

The password is encoded using UTF-8.

The complete 39-byte header is used as
Additional Authenticated Data (AAD).

## 5. PNG Steganography Specification

The PNG adapter uses RGB LSB embedding.

Rules:

1. Read the PNG pixel data as RGBA.
2. Process pixels in row-major order.
3. Use red, green and blue channels.
4. Skip alpha channels.
5. Store one payload bit in each channel's least significant bit.
6. Process each byte from most significant bit to least significant bit.

Before the encrypted envelope, store a
four-byte unsigned big-endian length prefix.

The prefix represents the envelope length in bytes.

## 6. Extraction Procedure

A compatible application must:

1. Read the PNG image.
2. Extract RGB least significant bits.
3. Recover the four-byte length prefix.
4. Extract the complete encrypted envelope.
5. Validate the ABST magic identifier.
6. Validate the version and algorithm identifiers.
7. Read the salt, nonce and ciphertext.
8. Derive the encryption key from the supplied password.
9. Authenticate and decrypt using AES-256-GCM.
10. Return the original plaintext.

## 7. Compatibility

An independent implementation is compatible
when it follows this specification exactly.

Compatible applications must use the same:

- Header layout
- Byte order
- Bit ordering
- Pixel traversal order
- Key derivation parameters
- Encryption algorithm
- Authentication data

## 8. Security Limitations

ASIF does not guarantee undetectable steganography.

Sequential LSB embedding may be detected by
statistical steganalysis.

Resizing, recompressing or editing a carrier
image may destroy the concealed payload.

Users should protect their passwords and
use sufficiently strong passphrases.

## 9. Versioning

Current version: 0.1

Future changes to the binary envelope or
cryptographic algorithms must use an
appropriately versioned format specification.

---

ABOBI STEGOLAB
Open Steganography Research Project
