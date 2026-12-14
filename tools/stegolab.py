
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
MAX_IMAGE_PIXELS = 40_000_000


def extract_envelope(image_path):
    with Image.open(image_path) as image:
        if image.format != "PNG":
            raise ValueError("Only PNG images are supported.")

        width, height = image.size

        if width * height > MAX_IMAGE_PIXELS:
            raise ValueError(
                f"Image exceeds the {MAX_IMAGE_PIXELS:,}-pixel limit."
            )
        maximum = (width * height * 3) // 8 - 4

        if maximum < HEADER_LENGTH + 16:
            raise ValueError("Image is too small.")

        output = bytearray()
        accumulator = 0
        bit_count = 0
        target_length = None

        for y in range(height):
            row = image.crop(
                (0, y, width, y + 1)
            ).convert("RGB").tobytes()

            for channel in row:
                accumulator = (accumulator << 1) | (channel & 1)
                bit_count += 1

                if bit_count == 8:
                    output.append(accumulator)
                    accumulator = 0
                    bit_count = 0

                    if len(output) == 4:
                        payload_length = struct.unpack(">I", output)[0]

                        if payload_length < HEADER_LENGTH + 16:
                            raise ValueError("No valid hidden payload found.")

                        if payload_length > maximum:
                            raise ValueError("Invalid payload length.")

                        target_length = payload_length + 4

                    if target_length is not None and len(output) == target_length:
                        return bytes(output[4:])

    raise ValueError("Incomplete hidden payload.")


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
    
