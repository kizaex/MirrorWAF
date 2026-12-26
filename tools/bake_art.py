"""Запекает арт шапки из фотографии: static/art-src.jpg -> static/art.bin.

Pillow нужен только здесь, при запекании. В приложении арт читается готовым:
``art.bin`` — zlib(цвет RGBA + поле чернил), и рендер Брайля в консоль считается
уже из него, без зависимостей.

Запуск из корня проекта::

    .venv/Scripts/python.exe tools/bake_art.py               # запечь art.bin
    .venv/Scripts/python.exe tools/bake_art.py --preview 100 --crop head

Почему «чернила», а не яркость. Терминал тёмный, а точки Брайля светлые: если
рисовать яркие части картинки, лицо превращается в плотное пятно, а чёрные
контуры (глаза, чёлка, воротник) — в дырки, то есть исчезают. Поэтому поле
чернил собирается из краёв (Sobel по сглаженной яркости) и лишь слегка из
тени: линии рисуются точками, заливка остаётся редкой, и портрет читается как
гравюра. Цвет знакоместа берётся из фотографии — розовые волосы, синие глаза,
серый воротник.

Фон вырезается заливкой от краёв кадра: белое, связанное с рамкой, становится
прозрачным, а светлые части внутри портрета (воротник, блик на волосах) остаются.
"""

from __future__ import annotations

import argparse
import struct
import sys
import zlib
from collections import deque
from pathlib import Path

import numpy as np
from PIL import Image, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "static" / "art-src.jpg"
DST = ROOT / "static" / "art.bin"
PREVIEW = ROOT / "static" / "art-preview.png"

MAGIC = b"TLART3"
#: Порог «белого фона»: насколько пиксель может отличаться от чистого белого.
BG_TOLERANCE = 26
#: Доля краёв в поле чернил. Остальное — тени: они дают объём, но не забивают лицо.
EDGE_WEIGHT = 0.78
#: Ширина радиуса сглаживания перед Sobel: меньше — шум от текстуры волос.
EDGE_BLUR = 1.4
#: Показатель степени поля чернил: меньше 1 поднимает слабые линии (глаза, брови).
INK_GAMMA = 0.78
#: Длинная сторона запечённой картинки в пикселях.
TARGET_LONG_SIDE = 480

#: Кадрирование: «bust» — весь портрет, «head» — голова и воротник, лицо крупнее.
CROPS: dict[str, tuple[float, float]] = {"bust": (0.0, 1.0), "head": (0.0, 0.74)}


def cut_background(img: Image.Image) -> Image.Image:
    """Вырезать белый фон, связанный с рамкой кадра, и обрезать по портрету."""
    rgb = np.asarray(img.convert("RGB"), dtype=np.int16)
    height, width = rgb.shape[:2]
    # «Белое» — минимум по каналам близок к 255: чистый белый фон не имеет
    # цветного оттенка, поэтому минимум канала надёжнее средней яркости.
    whiteish = rgb.min(axis=2) >= 255 - BG_TOLERANCE
    background = np.zeros((height, width), dtype=bool)
    queue: deque[tuple[int, int]] = deque()
    for x in range(width):
        for y in (0, height - 1):
            if whiteish[y, x] and not background[y, x]:
                background[y, x] = True
                queue.append((y, x))
    for y in range(height):
        for x in (0, width - 1):
            if whiteish[y, x] and not background[y, x]:
                background[y, x] = True
                queue.append((y, x))
    while queue:
        y, x = queue.popleft()
        for dy, dx in ((1, 0), (-1, 0), (0, 1), (0, -1)):
            ny, nx = y + dy, x + dx
            if 0 <= ny < height and 0 <= nx < width and whiteish[ny, nx] and not background[ny, nx]:
                background[ny, nx] = True
                queue.append((ny, nx))

    alpha = np.where(background, 0, 255).astype(np.uint8)
    rgba = np.dstack([np.asarray(img.convert("RGB"), dtype=np.uint8), alpha])
    result = Image.fromarray(rgba, mode="RGBA")
    box = result.getchannel("A").getbbox()
    if box:
        pad = 3
        left, top, right, bottom = box
        result = result.crop(
            (max(0, left - pad), max(0, top - pad),
             min(width, right + pad), min(height, bottom + pad))
        )
    return result


def ink_field(img: Image.Image) -> np.ndarray:
    """Поле чернил 0..1: края линий сильные, плоские заливки почти пустые."""
    alpha = np.asarray(img.getchannel("A"), dtype=np.float32) / 255.0
    luma = np.asarray(img.convert("RGB"), dtype=np.float32) @ np.array(
        [0.299, 0.587, 0.114], dtype=np.float32
    )
    grey = img.convert("L")
    smooth = np.asarray(grey.filter(ImageFilter.GaussianBlur(EDGE_BLUR)), dtype=np.float32)
    gy, gx = np.gradient(smooth)
    edge = np.hypot(gx, gy)
    # Силуэт лица граничит с прозрачным фоном, а не с цветом: Sobel по RGB там
    # ничего не видит. Градиент альфы возвращает контур головы и волос.
    ay, ax = np.gradient(alpha)
    silhouette = np.hypot(ax, ay) * 255.0
    # Тонкие тёмные штрихи рисунка (чёлка, ресницы, губы, швы воротника) видны
    # не градиентом, а провалом яркости относительно окрестности.
    local = np.asarray(grey.filter(ImageFilter.GaussianBlur(3.0)), dtype=np.float32)
    strokes = np.clip((local - luma) / 45.0, 0.0, 1.0)
    # Радужка — насыщенный синий без краёв: без отдельного слагаемого она
    # остаётся пустой, и глаза теряются. Берём только синие пиксели, чтобы
    # розовые волосы не заливались точками.
    rgb = np.asarray(img.convert("RGB"), dtype=np.float32)
    chroma = np.clip((rgb.max(axis=2) - rgb.min(axis=2) - 40.0) / 70.0, 0.0, 1.0)
    iris = np.where(rgb[..., 2] >= rgb[..., 0] + 25.0, chroma, 0.0)
    ink = (
        EDGE_WEIGHT * np.clip(edge / max(1e-6, float(np.percentile(edge, 99.5))), 0.0, 1.0)
        + 0.15 * strokes
        + 0.35 * iris
        + 0.95 * np.clip(silhouette / max(1e-6, float(silhouette.max())), 0.0, 1.0)
    )
    # Растяжка по перцентилям внутри портрета: диапазон точек используется целиком.
    mask = alpha > 0.2
    if mask.any():
        lo, hi = np.percentile(ink[mask], (45, 99.5))
        if hi - lo > 1e-6:
            ink = np.clip((ink - lo) / (hi - lo), 0.0, 1.0)
    ink = np.power(ink, INK_GAMMA)
    return np.where(mask, ink, 0.0).astype(np.float32)


def fit_long_side(img: Image.Image, target: int = TARGET_LONG_SIDE) -> Image.Image:
    width, height = img.size
    scale = target / max(width, height)
    if scale >= 1:
        return img
    return img.resize((max(1, round(width * scale)), max(1, round(height * scale))), Image.LANCZOS)


def prepare(crop: str) -> tuple[np.ndarray, np.ndarray]:
    """RGBA (0..255) и поле чернил (0..1), уже обрезанные и сжатые."""
    source = Image.open(SRC)
    cut = cut_background(source)
    if crop != "bust":
        top, bottom = CROPS[crop]
        width, height = cut.size
        cut = cut.crop((0, int(height * top), width, int(height * bottom)))
    cut = fit_long_side(cut)
    ink = ink_field(cut)
    rgba = np.asarray(cut, dtype=np.uint8)
    return rgba, ink


def bake(crop: str) -> tuple[int, int, int]:
    rgba, ink = prepare(crop)
    height, width = rgba.shape[:2]
    payload = rgba.tobytes() + (np.clip(ink, 0, 1) * 255).astype(np.uint8).tobytes()
    header = MAGIC + struct.pack("<HHB", height, width, len(CROPS))
    DST.write_bytes(header + zlib.compress(payload, 9))
    return width, height, DST.stat().st_size


BIT = {(0, 0): 0x01, (0, 1): 0x02, (0, 2): 0x04,
       (1, 0): 0x08, (1, 1): 0x10, (1, 2): 0x20,
       (0, 3): 0x40, (1, 3): 0x80}


def load(dst: Path = DST) -> tuple[np.ndarray, np.ndarray]:
    raw = dst.read_bytes()
    assert raw[: len(MAGIC)] == MAGIC, "art.bin не той версии: перезапеки tools/bake_art.py"
    height, width, _ = struct.unpack("<HHB", raw[len(MAGIC): len(MAGIC) + 5])
    data = np.frombuffer(zlib.decompress(raw[len(MAGIC) + 5:]), dtype=np.uint8)
    pixels = height * width
    rgba = data[: pixels * 4].reshape(height, width, 4).astype(np.float32)
    ink = data[pixels * 4:].reshape(height, width).astype(np.float32) / 255.0
    return rgba, ink


def draw_preview(cols: int, out: Path = PREVIEW) -> tuple[int, int]:
    """Превью настоящим рендером приложения: что видно здесь, то и в консоли."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import orchestrator

    grid = orchestrator.render_photo(cols, 10**4)
    rows = len(grid)
    if not rows:
        raise SystemExit("art.bin пуст: превью не из чего рисовать")
    cols = len(grid[0])
    # Знакоместо терминала вдвое выше ширины: клетка 8x16 пикселей, точка Брайля
    # 3x3 с просветом. Встык точки врут — картинка слипается в сплошную плиту.
    canvas = Image.new("RGB", (cols * 8, rows * 16), (13, 13, 16))
    pix = canvas.load()
    for cy, line in enumerate(grid):
        for cx, (char, color) in enumerate(line):
            if char == " " or not color:
                continue
            rgb = tuple(int(value) for value in color[4:-1].split(","))
            bits = ord(char) - 0x2800
            for (px, py), bit in BIT.items():
                if not bits & bit:
                    continue
                x0, y0 = cx * 8 + px * 4 + 1, cy * 16 + py * 4 + 1
                for y in range(y0, y0 + 3):
                    for x in range(x0, x0 + 3):
                        pix[x, y] = rgb
    canvas.save(out)
    return cols, rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crop", default="bust", choices=sorted(CROPS))
    parser.add_argument("--preview", default="100", help="ширина превью в знакоместах (0 — без превью)")
    args = parser.parse_args()
    width, height, size = bake(args.crop)
    print(f"art.bin: {width}x{height}, {size // 1024} КБ, кроп {args.crop}")
    if args.preview and args.preview != "0":
        cols, rows = draw_preview(int(args.preview))
        print(f"превью: {cols}x{rows} знакомест -> {PREVIEW}")


if __name__ == "__main__":
    main()
