from __future__ import annotations

import argparse
import struct
from collections import deque
from pathlib import Path
from typing import cast

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, Qt
from PySide6.QtGui import QImage, QImageWriter

ROOT = Path(__file__).resolve().parents[1]
SOURCE_LOGO = ROOT / "gguard" / "data" / "gguard-logo.png"
OUTPUT_ICON = ROOT / "gguard" / "data" / "gguard-icon.ico"
# Versão simplificada (close na aranha) usada em 16–32 px, onde o emblema
# completo vira uma mancha ilegível.
SMALL_SOURCE = ROOT / "gguard" / "data" / "gguard-icon-small.png"
SMALL_MAX_SIZE = 32
ICON_SIZES = (16, 24, 32, 48, 64, 128, 256)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _remove_connected_black_background(image: QImage) -> QImage:
    image = image.convertToFormat(QImage.Format.Format_ARGB32)
    width = image.width()
    height = image.height()
    pixel_count = width * height
    transparent = bytearray(pixel_count)
    pending: deque[int] = deque()

    def is_background(index: int) -> bool:
        pixel = image.pixel(index % width, index // width)
        red = (pixel >> 16) & 0xFF
        green = (pixel >> 8) & 0xFF
        blue = pixel & 0xFF
        return max(red, green, blue) <= 18

    def enqueue(index: int) -> None:
        if not transparent[index] and is_background(index):
            transparent[index] = 1
            pending.append(index)

    for x in range(width):
        enqueue(x)
        enqueue((height - 1) * width + x)
    for y in range(height):
        enqueue(y * width)
        enqueue(y * width + width - 1)

    while pending:
        index = pending.popleft()
        x = index % width
        if x:
            enqueue(index - 1)
        if x + 1 < width:
            enqueue(index + 1)
        if index >= width:
            enqueue(index - width)
        if index + width < pixel_count:
            enqueue(index + width)

    for index, is_transparent in enumerate(transparent):
        if is_transparent:
            x = index % width
            y = index // width
            pixel = image.pixel(x, y)
            image.setPixel(x, y, pixel & 0x00FFFFFF)

    for y in range(height):
        for x in range(width):
            index = y * width + x
            if transparent[index]:
                continue
            edge = (
                (x > 0 and transparent[index - 1])
                or (x + 1 < width and transparent[index + 1])
                or (y > 0 and transparent[index - width])
                or (y + 1 < height and transparent[index + width])
            )
            if not edge:
                continue
            pixel = image.pixel(x, y)
            brightness = max((pixel >> 16) & 0xFF, (pixel >> 8) & 0xFF, pixel & 0xFF)
            if brightness < 72:
                alpha = max(0, min(255, round((brightness - 18) * 255 / 54)))
                image.setPixel(x, y, (alpha << 24) | (pixel & 0x00FFFFFF))

    return image


def _encode_icon(images: list[tuple[int, bytes]]) -> bytes:
    directory = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    image_offset = 6 + 16 * len(images)
    entries = bytearray()

    for size, data in images:
        encoded_size = 0 if size == 256 else size
        entries.extend(
            struct.pack(
                "<BBBBHHII",
                encoded_size,
                encoded_size,
                0,
                0,
                1,
                32,
                len(data),
                image_offset,
            )
        )
        image_offset += len(data)

    directory.extend(entries)
    for _, data in images:
        directory.extend(data)
    return bytes(directory)


def generate_icon(
    source: Path = SOURCE_LOGO,
    output: Path = OUTPUT_ICON,
    small_source: Path | None = SMALL_SOURCE,
) -> None:
    logo = QImage(str(source))
    if logo.isNull():
        raise ValueError(f"Não foi possível carregar a arte do logotipo: {source}")

    logo = logo.convertToFormat(QImage.Format.Format_ARGB32)
    already_transparent = logo.hasAlphaChannel() and logo.pixelColor(0, 0).alpha() == 0
    # Arte com fundo transparente fica como está; só arte com fundo preto sólido
    # passa pela remoção do fundo (senão o interior escuro do emblema some).
    transparent_logo = logo if already_transparent else _remove_connected_black_background(logo)
    small_logo = transparent_logo
    if small_source is not None and small_source.is_file():
        small_image = QImage(str(small_source))
        if not small_image.isNull():
            small_logo = small_image.convertToFormat(QImage.Format.Format_ARGB32)
    frames: list[tuple[int, bytes]] = []
    for size in ICON_SIZES:
        base = small_logo if size <= SMALL_MAX_SIZE else transparent_logo
        frame = base.scaled(
            size,
            size,
            Qt.AspectRatioMode.IgnoreAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
        buffer_data = QByteArray()
        buffer = QBuffer(buffer_data)
        if not buffer.open(QIODevice.OpenModeFlag.WriteOnly):
            raise OSError("Não foi possível preparar a imagem do ícone.")
        if not QImageWriter(buffer, b"PNG").write(frame):
            raise OSError(f"Não foi possível codificar o quadro de ícone {size}x{size}.")
        frames.append((size, cast(bytes, buffer_data.data())))

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(_encode_icon(frames))


def verify_executable_icon(executable: Path) -> None:
    if not executable.is_file():
        raise FileNotFoundError(f"Executável não encontrado: {executable}")

    from PyInstaller.compat import win32api  # type: ignore[import-untyped]

    module = win32api.LoadLibraryEx(str(executable.resolve()), 0, 2)
    try:
        groups = win32api.EnumResourceNames(module, 14)
        if not groups:
            raise ValueError("O executável não contém recurso de grupo de ícones (RT_GROUP_ICON).")

        group_data = win32api.LoadResource(module, 14, groups[0])
        reserved, resource_type, count = struct.unpack_from("<HHH", group_data)
        if reserved != 0 or resource_type != 1 or count != len(ICON_SIZES):
            raise ValueError(
                "O grupo de ícones embutido tem cabeçalho ou número de tamanhos inválido."
            )

        found_sizes: set[int] = set()
        for index in range(count):
            entry = struct.unpack_from("<BBBBHHIH", group_data, 6 + index * 14)
            width, height, _, _, planes, bit_count, byte_count, icon_id = entry
            size = 256 if width == 0 else width
            if height != width or planes != 1 or bit_count != 32:
                raise ValueError("O grupo de ícones embutido contém um quadro inválido.")

            image_data = win32api.LoadResource(module, 3, icon_id)
            if len(image_data) != byte_count or not image_data.startswith(PNG_SIGNATURE):
                raise ValueError(f"O recurso de ícone {size}x{size} está ausente ou inválido.")
            image_width, image_height = struct.unpack_from(">II", image_data, 16)
            if image_width != size or image_height != size:
                raise ValueError(f"O recurso de ícone {size}x{size} tem dimensões inconsistentes.")
            found_sizes.add(size)

        if found_sizes != set(ICON_SIZES):
            raise ValueError(f"Tamanhos de ícone embutidos incorretos: {sorted(found_sizes)}")
    finally:
        win32api.FreeLibrary(module)

    print(f"Ícone GGUARD verificado no executável: {executable}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Gera ou verifica o ícone Windows do GGUARD.")
    parser.add_argument("--source", type=Path, default=SOURCE_LOGO)
    parser.add_argument("--output", type=Path, default=OUTPUT_ICON)
    parser.add_argument("--verify-executable", type=Path)
    args = parser.parse_args()

    try:
        if args.verify_executable is not None:
            verify_executable_icon(args.verify_executable)
        else:
            generate_icon(args.source, args.output)
            print(f"Ícone GGUARD gerado: {args.output}")
    except (OSError, ValueError, struct.error) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
