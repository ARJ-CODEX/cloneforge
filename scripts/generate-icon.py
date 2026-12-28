#!/usr/bin/env python3
"""Generate the original CloneForge launcher icon set.

Design (clean-room, original artwork drawn from geometric primitives):
  * FORGE identity: glossy black dominant, shiny gold second, glossy red accent.
  * Gold / red / black palette only. No white or off-white pixel anywhere.
  * The glossy black rounded frame occupies 75% of the canvas width and is
    centred, so the area outside the frame is fully transparent and the
    complete artwork stays inside the frame with a wide safe-zone margin.
  * Two overlapping phone tiles (gold in front, red behind) express the
    "one app, second copy" idea without copying any existing product art.

Android adaptive-icon standard applied by android/build.py:
  * Foreground/background layers are 108 dp; only the inner 72 dp is shown
    and the central 66 dp is the safe zone no OEM mask clips. The build
    places this icon at 75% of the 108 dp foreground layer, so the frame
    spans 60.75 dp (inside the 66 dp safe zone) over a full-bleed glossy
    black background layer, plus a monochrome layer for themed icons.

Outputs (repository root): icon-1024.png, icon-512.png, icon-192.png,
icon-maskable-512.png, apple-touch-icon.png, favicon.ico,
icon-contact-sheet.png. The matching vector source is icon.svg.
"""

from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
SS = 4  # supersampling factor for smooth flat edges
SIZE = 1024

# Palette: gold, red, black only (gloss = lighter tint of the same hue).
BLACK_HI = (58, 58, 66)
BLACK_LO = (4, 4, 6)
GOLD_HI = (255, 217, 92)
GOLD_LO = (196, 128, 4)
GOLD_GLOSS = (255, 233, 168)
RED_HI = (255, 64, 48)
RED_LO = (168, 0, 24)
RED_GLOSS = (255, 138, 112)
SCREEN = (10, 10, 13)


def diagonal_gradient(size, hi, lo):
    """Top-left `hi` to bottom-right `lo` RGB gradient image."""
    axis = np.linspace(0.0, 1.0, size, dtype=np.float32)
    t = (axis[None, :] + axis[:, None]) / 2.0
    hi_a = np.array(hi, dtype=np.float32)
    lo_a = np.array(lo, dtype=np.float32)
    rgb = hi_a[None, None, :] * (1.0 - t[:, :, None]) + lo_a[None, None, :] * t[:, :, None]
    return Image.fromarray(rgb.astype(np.uint8), "RGB")


def rounded_mask(size, box, radius):
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(box, radius=radius, fill=255)
    return mask


def gloss_band(size, box, radius, color, alpha):
    """Soft diagonal gloss clipped to a rounded rectangle."""
    layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    x0, y0, x1, y1 = box
    w = x1 - x0
    poly = [
        (x0 + 0.08 * w, y1),
        (x0 + 0.52 * w, y0),
        (x0 + 0.78 * w, y0),
        (x0 + 0.34 * w, y1),
    ]
    ImageDraw.Draw(layer).polygon(poly, fill=color + (alpha,))
    layer.putalpha(
        Image.composite(
            layer.getchannel("A"),
            Image.new("L", (size, size), 0),
            rounded_mask(size, box, radius),
        )
    )
    return layer


def paste_shape(base, box, radius, hi, lo, gloss_color, gloss_alpha):
    size = base.width
    shape = diagonal_gradient(size, hi, lo).convert("RGBA")
    shape.putalpha(rounded_mask(size, box, radius))
    base.alpha_composite(shape)
    base.alpha_composite(gloss_band(size, box, radius, gloss_color, gloss_alpha))


def draw_icon(size=SIZE):
    """Draw the icon at `size` px (frame = 75% of canvas, transparent outside)."""
    s = size * SS
    u = s / 1024.0  # unit scale from the 1024 design grid

    def b(x0, y0, x1, y1):
        return (x0 * u, y0 * u, x1 * u, y1 * u)

    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))

    # Glossy black rounded frame: 128..896 on the 1024 grid = 75% of canvas.
    frame = b(128, 128, 896, 896)
    paste_shape(img, frame, 176 * u, BLACK_HI, BLACK_LO, (92, 92, 104), 46)

    # Thin shiny-gold inner ring.
    ring = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    rd = ImageDraw.Draw(ring)
    rd.rounded_rectangle(b(154, 154, 870, 870), radius=152 * u,
                         outline=GOLD_HI + (255,), width=max(2, int(9 * u)))
    img.alpha_composite(ring)

    # Rear tile: glossy red phone, upper right.
    paste_shape(img, b(472, 238, 732, 678), 56 * u, RED_HI, RED_LO, RED_GLOSS, 70)
    paste_shape(img, b(500, 286, 704, 630), 36 * u, (26, 26, 32), SCREEN,
                (92, 92, 104), 34)
    d = ImageDraw.Draw(img)
    # Rear screen: small gold app squares.
    for cx, cy in ((556, 356), (648, 356), (556, 448), (648, 448)):
        d.rounded_rectangle(b(cx - 30, cy - 30, cx + 30, cy + 30),
                            radius=16 * u, fill=GOLD_HI + (255,))
    d.ellipse(b(592, 248, 612, 268), fill=(30, 6, 8, 255))  # camera dot

    # Front tile: shiny gold phone, lower left, overlapping the red tile.
    paste_shape(img, b(298, 322, 592, 782), 60 * u, GOLD_HI, GOLD_LO,
                GOLD_GLOSS, 80)
    paste_shape(img, b(328, 372, 562, 732), 38 * u, (26, 26, 32), SCREEN,
                (92, 92, 104), 34)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle(b(405, 338, 485, 354), radius=8 * u,
                        fill=(84, 52, 0, 255))  # speaker bar
    d.ellipse(b(430, 742, 460, 772), fill=(84, 52, 0, 255))  # home dot
    # Front screen: two overlapping mini tiles, red over gold.
    d.rounded_rectangle(b(362, 420, 466, 524), radius=24 * u,
                        fill=GOLD_HI + (255,))
    d.rounded_rectangle(b(424, 482, 528, 586), radius=24 * u,
                        fill=RED_HI + (255,))
    # Duplicate dots under the mini tiles.
    for cx in (392, 445, 498):
        d.ellipse(b(cx - 13, 632, cx + 13, 658), fill=GOLD_HI + (255,))

    return img.resize((size, size), Image.LANCZOS)


def adaptive_preview(icon, px, shape):
    """Simulate an Android adaptive icon accurately: build the full 108 dp
    layer (foreground artwork at 75%), then show only the central 72 dp
    visible viewport that launchers mask, scaled to px."""
    layer_px = int(round(px * 108 / 72))
    layer = diagonal_gradient(layer_px, BLACK_HI, BLACK_LO).convert("RGBA")
    fg_size = int(layer_px * 0.75)
    fg = icon.resize((fg_size, fg_size), Image.LANCZOS)
    layer.alpha_composite(fg, ((layer_px - fg_size) // 2,
                               (layer_px - fg_size) // 2))
    offset = (layer_px - px) // 2
    layer = layer.crop((offset, offset, offset + px, offset + px))
    if shape == "circle":
        mask = Image.new("L", (px, px), 0)
        ImageDraw.Draw(mask).ellipse((0, 0, px - 1, px - 1), fill=255)
    elif shape == "rounded":
        mask = rounded_mask(px, (0, 0, px - 1, px - 1), int(px * 0.22))
    elif shape == "squircle":
        axis = np.linspace(-1.0, 1.0, px, dtype=np.float32)
        xx, yy = np.meshgrid(axis, axis)
        inside = (np.abs(xx) ** 4 + np.abs(yy) ** 4) <= 1.0
        mask = Image.fromarray((inside * 255).astype(np.uint8), "L")
    else:
        raise ValueError(shape)
    out = Image.new("RGBA", (px, px), (0, 0, 0, 0))
    out.paste(layer, (0, 0), mask)
    return out


def checker(px, cell=24):
    img = Image.new("RGB", (px, px), (28, 28, 33))
    d = ImageDraw.Draw(img)
    for y in range(0, px, cell):
        for x in range(0, px, cell):
            if (x // cell + y // cell) % 2:
                d.rectangle((x, y, x + cell - 1, y + cell - 1), fill=(44, 44, 52))
    return img.convert("RGBA")


def font(px):
    candidates = (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
        "C:/Windows/Fonts/arial.ttf",
    )
    for path in candidates:
        if Path(path).is_file():
            return ImageFont.truetype(path, px)
    return ImageFont.load_default(size=px)


def contact_sheet(icon):
    """Approval sheet: masks, actual small sizes, maskable and monochrome."""
    sheet = Image.new("RGB", (1680, 1440), (16, 16, 19))
    d = ImageDraw.Draw(sheet)
    gold = (232, 179, 60)
    d.text((48, 36), "CloneForge icon - approval contact sheet",
           font=font(40), fill=gold)
    d.text((48, 92), "FORGE glossy black / shiny gold / glossy red - no white - "
                     "transparent outside frame",
           font=font(26), fill=(198, 142, 40))

    cell = 360
    panels = [
        ("Standalone (transparent)", None),
        ("Adaptive: circle mask", "circle"),
        ("Adaptive: squircle mask", "squircle"),
        ("Adaptive: rounded mask", "rounded"),
    ]
    for i, (label, shape) in enumerate(panels):
        x = 48 + i * (cell + 48)
        y = 150
        bg = checker(cell)
        if shape is None:
            art = icon.resize((cell, cell), Image.LANCZOS)
        else:
            art = adaptive_preview(icon, cell, shape)
        bg.alpha_composite(art)
        sheet.paste(bg.convert("RGB"), (x, y))
        d.text((x, y + cell + 14), label, font=font(25), fill=gold)

    # Actual launcher sizes, shown at true pixel size and magnified x4.
    y = 620
    d.text((48, y), "Actual sizes (true px, then x4 nearest-neighbour):",
           font=font(28), fill=gold)
    x = 48
    for px in (96, 64, 48, 32):
        small = icon.resize((px, px), Image.LANCZOS)
        bg = Image.new("RGBA", (px * 4 + 24, px * 5 + 32), (0, 0, 0, 0))
        bg.alpha_composite(checker(px * 4 + 24).resize(
            (px * 4 + 24, px * 5 + 32)), (0, 0))
        bg.alpha_composite(small, (12, 12))
        bg.alpha_composite(small.resize((px * 4, px * 4), Image.NEAREST),
                           (12, 20 + px))
        sheet.paste(bg.convert("RGB"), (x, y + 52))
        d.text((x, y + 52 + px * 5 + 40), f"{px} px",
               font=font(25), fill=gold)
        x += px * 4 + 72

    # Maskable (extra inset) and monochrome themed preview.
    maskable = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
    inner = icon.resize((320, 320), Image.LANCZOS)  # frame = 46.9% of canvas
    maskable.alpha_composite(inner, (96, 96))
    bg = checker(300)
    bg.alpha_composite(maskable.resize((300, 300), Image.LANCZOS))
    sheet.paste(bg.convert("RGB"), (1232, y + 52))
    d.text((1232, y + 366), "Maskable 512", font=font(25), fill=gold)

    mono = monochrome(icon).resize((300, 300), Image.LANCZOS)
    bg2 = Image.new("RGBA", (300, 300), (24, 24, 28, 255))
    bg2.alpha_composite(mono)
    sheet.paste(bg2.convert("RGB"), (1232, y + 430))
    d.text((1232, y + 744), "Monochrome (themed)", font=font(25), fill=gold)

    sheet.save(ROOT / "icon-contact-sheet.png")
    return maskable


def monochrome(icon):
    """Single-colour silhouette of the gold/red tiles for themed icons.

    Android tints the monochrome layer from its alpha channel, so only the
    tile shapes are kept; the black frame and screens become transparent.
    """
    arr = np.array(icon).astype(np.int16)
    r, g, b, a = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2], arr[:, :, 3]
    saturated = (np.maximum(np.maximum(r, g), b)
                 - np.minimum(np.minimum(r, g), b) > 70) & (a > 128)
    out = np.zeros((icon.height, icon.width, 4), dtype=np.uint8)
    out[saturated] = (232, 179, 60, 255)
    return Image.fromarray(out, "RGBA")


def verify(path):
    img = Image.open(path).convert("RGBA")
    arr = np.array(img)
    opaque = arr[:, :, 3] > 0
    near_white = opaque & (arr[:, :, 0] >= 240) & (arr[:, :, 1] >= 240) \
        & (arr[:, :, 2] >= 240)
    corners = [img.getpixel(p)[3] for p in
               ((0, 0), (img.width - 1, 0), (0, img.height - 1),
                (img.width - 1, img.height - 1))]
    bbox = img.getchannel("A").getbbox()
    print(f"{path.name}: {img.width}x{img.height} "
          f"near-white px={int(near_white.sum())} corner alpha={corners} "
          f"alpha bbox={bbox}")
    assert int(near_white.sum()) == 0, f"white/off-white pixel in {path.name}"
    assert corners == [0, 0, 0, 0], f"corners not transparent in {path.name}"


def main():
    icon = draw_icon(SIZE)
    icon.save(ROOT / "icon-1024.png")
    icon.resize((512, 512), Image.LANCZOS).save(ROOT / "icon-512.png")
    icon.resize((192, 192), Image.LANCZOS).save(ROOT / "icon-192.png")
    icon.resize((180, 180), Image.LANCZOS).save(ROOT / "apple-touch-icon.png")
    icon.resize((256, 256), Image.LANCZOS).save(
        ROOT / "favicon.ico",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])
    maskable = contact_sheet(icon)
    maskable.save(ROOT / "icon-maskable-512.png")
    for name in ("icon-1024.png", "icon-512.png", "icon-192.png",
                 "icon-maskable-512.png", "apple-touch-icon.png"):
        verify(ROOT / name)
    print("icon set written to", ROOT)


if __name__ == "__main__":
    main()
