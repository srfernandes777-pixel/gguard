import struct
import tempfile
import unittest
from pathlib import Path

from PySide6.QtGui import QImage

from tools.generate_windows_icon import ICON_SIZES, generate_icon


class WindowsIconTests(unittest.TestCase):
    def test_icon_contains_transparent_multiresolution_frames(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "logo.png"
            output = root / "gguard.ico"

            logo = QImage(64, 64, QImage.Format.Format_ARGB32)
            logo.fill(0xFF000000)
            for y in range(16, 48):
                for x in range(16, 48):
                    logo.setPixel(x, y, 0xFFFF2020)
            self.assertTrue(logo.save(str(source), "PNG"))

            generate_icon(source, output, small_source=None)

            icon_bytes = output.read_bytes()
            reserved, resource_type, frame_count = struct.unpack_from("<HHH", icon_bytes)
            self.assertEqual((reserved, resource_type), (0, 1))
            self.assertEqual(frame_count, len(ICON_SIZES))
            offset = 6 + 16 * frame_count
            found_sizes = set()
            for index in range(frame_count):
                entry = struct.unpack_from("<BBBBHHII", icon_bytes, 6 + index * 16)
                width, height, _, _, _, bit_count, data_size, image_offset = entry
                size = 256 if width == 0 else width
                self.assertEqual(height, width)
                self.assertEqual(bit_count, 32)
                self.assertEqual(image_offset, offset)
                image_data = icon_bytes[image_offset : image_offset + data_size]
                frame = QImage.fromData(image_data, "PNG")
                self.assertFalse(frame.isNull())
                self.assertEqual((frame.width(), frame.height()), (size, size))
                self.assertTrue(frame.hasAlphaChannel())
                self.assertEqual(frame.pixelColor(0, 0).alpha(), 0)
                self.assertGreater(frame.pixelColor(size // 2, size // 2).alpha(), 0)
                found_sizes.add(size)
                offset += data_size

            self.assertEqual(found_sizes, set(ICON_SIZES))


if __name__ == "__main__":
    unittest.main()
