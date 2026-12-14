
import unittest
import struct

from tools.stegolab import (
    MAGIC,
    HEADER_LENGTH,
    decrypt_envelope,
    extract_envelope,
)

from PIL import Image
from pathlib import Path
from tempfile import TemporaryDirectory


def set_lsb_bytes(image, data):
    pixels = list(image.getdata())
    bit_index = 0

    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            pixel_index, channel = divmod(bit_index, 3)

            pixel = list(pixels[pixel_index])
            pixel[channel] = (pixel[channel] & 254) | bit
            pixels[pixel_index] = tuple(pixel)

            bit_index += 1

    image.putdata(pixels)


class TestDecryptEnvelope(unittest.TestCase):

    def test_rejects_incomplete_payload(self):
        with self.assertRaisesRegex(ValueError, "Payload is incomplete"):
            decrypt_envelope(b"short", "password")

    def test_rejects_unknown_magic(self):
        header = bytearray(HEADER_LENGTH + 16)
        header[:4] = b"FAIL"

        with self.assertRaisesRegex(ValueError, "Unknown payload format"):
            decrypt_envelope(bytes(header), "password")

    def test_rejects_unsupported_settings(self):
        header = bytearray(HEADER_LENGTH + 16)
        header[:4] = MAGIC
        header[4:7] = bytes([2, 1, 1])

        with self.assertRaisesRegex(ValueError, "Unsupported encryption settings"):
            decrypt_envelope(bytes(header), "password")

    def test_rejects_ciphertext_length_mismatch(self):
        header = bytearray(HEADER_LENGTH + 16)
        header[:4] = MAGIC
        header[4:7] = bytes([1, 1, 1])
        header[35:39] = struct.pack(">I", 100)

        with self.assertRaisesRegex(ValueError, "Ciphertext length mismatch"):
            decrypt_envelope(bytes(header), "password")


class TestExtractEnvelope(unittest.TestCase):

    def test_rejects_non_png_image(self):
        with TemporaryDirectory() as temp_dir:
            image_path = Path(temp_dir) / "test.jpg"
            Image.new("RGB", (16, 16)).save(image_path, format="JPEG")

            with self.assertRaisesRegex(ValueError, "Only PNG images are supported"):
                extract_envelope(image_path)

    def test_rejects_too_small_image(self):
        with TemporaryDirectory() as temp_dir:
            image_path = Path(temp_dir) / "small.png"
            Image.new("RGB", (4, 4)).save(image_path, format="PNG")

            with self.assertRaisesRegex(ValueError, "Image is too small"):
                extract_envelope(image_path)

    def test_rejects_image_without_valid_payload(self):
        with TemporaryDirectory() as temp_dir:
            image_path = Path(temp_dir) / "empty.png"
            Image.new("RGB", (32, 32), (0, 0, 0)).save(
                image_path, format="PNG"
            )

            with self.assertRaisesRegex(ValueError, "No valid hidden payload found"):
                extract_envelope(image_path)

    def test_rejects_payload_length_exceeding_capacity(self):
        with TemporaryDirectory() as temp_dir:
            image_path = Path(temp_dir) / "oversized_payload.png"
            image = Image.new("RGB", (32, 32), (0, 0, 0))

            set_lsb_bytes(image, (381).to_bytes(4, "big"))
            image.save(image_path, format="PNG")
            image.close()

            with self.assertRaisesRegex(ValueError, "Invalid payload length"):
                extract_envelope(image_path)


if __name__ == "__main__":
    unittest.main()
