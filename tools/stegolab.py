
import argparse
import getpass
import struct
import sys

from pathlib import Path
from PIL import Image

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


MAGIC = b"ABST"
HEADER_LENGTH = 39
ITERATIONS = 310000


def extract_envelope(image_path):

    image = Image.open(image_path)

    if image.format != "PNG":
        raise ValueError("Only PNG images are supported.")

    pixels = list(image.convert("RGBA").getdata())

    bits = []

    for r, g, b, a in pixels:
        bits.extend([
            r & 1,
            g & 1,
            b & 1
        ])

    def bits_to_bytes(bit_data):

        result = bytearray()

        for i in range(0, len(bit_data), 8):

            value = 0

            for bit in bit_data[i:i + 8]:
                value = (value << 1) | bit

            result.append(value)

        return bytes(result)

    if len(bits) < 32:
        raise ValueError("Image is too small.")

    length_data = bits_to_bytes(bits[:32])

    payload_length = struct.unpack(
        ">I",
        length_data
    )[0]

    maximum = len(bits) // 8 - 4

    if payload_length < HEADER_LENGTH + 16:
        raise ValueError("No valid hidden payload found.")

    if payload_length > maximum:
        raise ValueError("Invalid payload length.")

    payload_bits = bits[
        32:(payload_length + 4) * 8
    ]

    return bits_to_bytes(payload_bits)


def decrypt_envelope(envelope, password):

    if len(envelope) < HEADER_LENGTH + 16:
        raise ValueError("Payload is incomplete.")

    header = envelope[:HEADER_LENGTH]

    if header[:4] != MAGIC:
        raise ValueError("Unknown payload format.")

    if header[4:7] != bytes([1, 1, 1]):
        raise ValueError("Unsupported encryption settings.")

    salt = header[7:23]
    nonce = header[23:35]

    ciphertext_length = struct.unpack(
        ">I",
        header[35:39]
    )[0]

    ciphertext = envelope[HEADER_LENGTH:]

    if ciphertext_length != len(ciphertext):
        raise ValueError("Ciphertext length mismatch.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS
    )

    key = kdf.derive(password.encode("utf-8"))

    aes = AESGCM(key)

    plaintext = aes.decrypt(
        nonce,
        ciphertext,
        header
    )

    return plaintext


def main():

    parser = argparse.ArgumentParser(
        description="Abobi StegoLab Independent Extractor"
    )

    parser.add_argument(
        "image",
        help="Path to encoded PNG image"
    )

    parser.add_argument(
        "--password",
        help="Decryption password"
    )

    parser.add_argument(
        "--output",
        help="Save recovered message to a file"
    )

    args = parser.parse_args()

    password = args.password

    if password is None:
        password = getpass.getpass(
            "Enter decryption password: "
        )

    try:

        print("[+] Reading image...")

        envelope = extract_envelope(
            Path(args.image)
        )

        print("[+] Hidden payload extracted.")

        print("[+] Decrypting message...")

        recovered = decrypt_envelope(
            envelope,
            password
        )

        if args.output:

            Path(args.output).write_bytes(
                recovered
            )

            print("[+] Message recovered successfully.")
            print("[+] Saved to:", args.output)

        else:

            print("\n========== RECOVERED MESSAGE ==========\n")

            print(
                recovered.decode("utf-8")
            )

            print("\n========================================")

    except Exception as error:

        print("\n[ERROR]", error)

        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
    
