"""Derive the complete AegisShield standalone icon kit & 2x-retina brand showcase sheet.

Pure Pillow + NumPy (zero subprocess calls).
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT / "web" / "static"
ASSETS_DIR = ROOT / "docs" / "assets"

BG = (5, 8, 15)
CARD = (13, 20, 36, 224)
TEXT = (241, 245, 249)
MUTED = (148, 163, 184)
DIM = (100, 116, 139)
EMERALD = (34, 197, 94)
EMERALD_SOFT = (134, 239, 172)
CYAN = (6, 182, 212)
CYAN_SOFT = (125, 211, 252)
ORANGE = (255, 90, 31)
SLATE_BG = (241, 245, 249)


def _load_font(name: str, size: int) -> ImageFont.FreeTypeFont:
    candidates = {
        "bold": [r"C:\Windows\Fonts\segoeuib.ttf", r"C:\Windows\Fonts\arialbd.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
        "regular": [r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
        "mono_bold": [r"C:\Windows\Fonts\consolab.ttf", r"C:\Windows\Fonts\courbd.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"],
        "mono": [r"C:\Windows\Fonts\consola.ttf", r"C:\Windows\Fonts\cour.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"],
    }[name]
    for p in candidates:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()  # type: ignore[return-value]


def _square_center_crop(img: Image.Image) -> Image.Image:
    w, h = img.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    return img.crop((left, top, left + side, top + side))


def _rounded_mask(size: int, radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, size - 1, size - 1], radius=radius, fill=255)
    return mask


def _make_bg(w: int, h: int) -> Image.Image:
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    nx, ny = xx / max(1.0, float(w)), yy / max(1.0, float(h))
    g1 = np.exp(-((nx - 0.14) ** 2 / 0.08 + (ny - 0.25) ** 2 / 0.25))
    g2 = np.exp(-((nx - 0.85) ** 2 / 0.10 + (ny - 0.20) ** 2 / 0.25))
    g3 = np.exp(-((nx - 0.50) ** 2 / 0.15 + (ny - 0.90) ** 2 / 0.18))
    r = BG[0] + g1 * 18 + g2 * 5 + g3 * 8
    g = BG[1] + g1 * 34 + g2 * 30 + g3 * 16
    b = BG[2] + g1 * 22 + g2 * 48 + g3 * 28
    arr = np.stack([np.clip(r, 0, 255), np.clip(g, 0, 255), np.clip(b, 0, 255), np.full_like(r, 255)], axis=-1).astype(np.uint8)
    img = Image.fromarray(arr, mode="RGBA")
    grid = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grid)
    for x in range(0, w, 64):
        gd.line([(x, 0), (x, h)], fill=(148, 163, 184, 14), width=1)
    for y in range(0, h, 64):
        gd.line([(0, y), (w, y)], fill=(148, 163, 184, 14), width=1)
    return Image.alpha_composite(img, grid)


def _accent_bar(draw: ImageDraw.ImageDraw, w: int, h: int = 8) -> None:
    steps = 200
    for i in range(steps):
        t = i / max(1, steps - 1)
        if t < 0.45:
            k = t / 0.45
            col = tuple(int(EMERALD[c] * (1 - k) + CYAN[c] * k) for c in range(3)) + (255,)
        else:
            k = (t - 0.45) / 0.55
            col = tuple(int(CYAN[c] * (1 - k) + ORANGE[c] * k) for c in range(3)) + (255,)
        sx = int(w * (i / steps))
        ex = int(w * ((i + 1) / steps)) + 1
        draw.rectangle([sx, 0, ex, h], fill=col)


def _paste_squircle(canvas: Image.Image, icon_sq: Image.Image, x: int, y: int, size: int, glow_col: tuple[int, int, int] = EMERALD) -> None:
    scaled = icon_sq.resize((size, size), Image.Resampling.LANCZOS).convert("RGBA")
    mask = _rounded_mask(size, int(size * 0.22))
    glow = Image.new("RGBA", (size + 48, size + 48), (0, 0, 0, 0))
    ImageDraw.Draw(glow).rounded_rectangle([24, 24, size + 24, size + 24], radius=int(size * 0.22), fill=(*glow_col, 72))
    glow = glow.filter(ImageFilter.GaussianBlur(14))
    canvas.alpha_composite(glow, (x - 24, y - 24))
    out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    out.paste(scaled, (0, 0), mask)
    ImageDraw.Draw(out).rounded_rectangle([1, 1, size - 2, size - 2], radius=int(size * 0.22), outline=(148, 163, 184, 70), width=max(1, size // 128))
    canvas.alpha_composite(out, (x, y))


def build_brand_showcase(icon_sq: Image.Image) -> Path:
    W, H = 3200, 1040  # 2x retina -> 1600x520
    canvas = _make_bg(W, H)
    d = ImageDraw.Draw(canvas)
    _accent_bar(d, W, h=10)

    f_eyebrow = _load_font("mono_bold", 26)
    f_title = _load_font("bold", 96)
    f_sub = _load_font("mono", 28)
    f_lbl = _load_font("bold", 24)
    f_mono = _load_font("mono_bold", 22)
    f_small = _load_font("regular", 20)

    # Outer main hero icon card on left
    _paste_squircle(canvas, icon_sq, 108, 148, 620, EMERALD)
    d = ImageDraw.Draw(canvas)
    d.text((108, 816), "MASTER EMBLEM  ·  1024 → 16px SCALE READY", font=f_mono, fill=CYAN_SOFT)
    d.text((108, 858), "Fuses ERTechLab Radar Sweep + Terminal '>_' + Neon-Orange Speed Crest", font=f_small, fill=MUTED)

    # Right top lockup card
    card = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(card).rounded_rectangle([820, 128, 3092, 468], radius=34, fill=CARD, outline=(148, 163, 184, 58), width=3)
    canvas = Image.alpha_composite(canvas, card)
    d = ImageDraw.Draw(canvas)
    d.text((884, 168), "STANDALONE PRODUCT BRAND IDENTITY", font=f_eyebrow, fill=EMERALD_SOFT)
    d.text((884, 214), "AEGIS", font=f_title, fill=TEXT)
    tw = d.textlength("AEGIS", font=f_title)
    d.text((884 + tw, 214), "SHIELD", font=f_title, fill=EMERALD)
    d.text((888, 344), "BY ERTECHLAB  ·  UNIFIED CYBER DEFENSE FABRIC", font=f_sub, fill=CYAN_SOFT)
    d.rounded_rectangle([888, 400, 1480, 408], radius=4, fill=ORANGE)

    # Right bottom: scale tests (App / Dark / Light / Favicons) + Color Palette
    card2 = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(card2).rounded_rectangle([820, 514, 2210, 912], radius=34, fill=CARD, outline=(148, 163, 184, 58), width=3)
    ImageDraw.Draw(card2).rounded_rectangle([2250, 514, 3092, 912], radius=34, fill=CARD, outline=(148, 163, 184, 58), width=3)
    canvas = Image.alpha_composite(canvas, card2)
    d = ImageDraw.Draw(canvas)

    d.text((872, 552), "MULTI-SURFACE & FAVICON SCALE TEST", font=f_eyebrow, fill=CYAN_SOFT)
    # Dark tile
    _paste_squircle(canvas, icon_sq, 882, 622, 176, CYAN)
    # Light tile preview
    lt = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(lt).rounded_rectangle([1114, 610, 1326, 822], radius=32, fill=(*SLATE_BG, 255))
    canvas = Image.alpha_composite(canvas, lt)
    _paste_squircle(canvas, icon_sq, 1138, 634, 164, ORANGE)
    # Circular avatar mask preview
    circ_s = 176
    circ_img = icon_sq.resize((circ_s, circ_s), Image.Resampling.LANCZOS).convert("RGBA")
    cmask = Image.new("L", (circ_s, circ_s), 0)
    ImageDraw.Draw(cmask).ellipse([0, 0, circ_s - 1, circ_s - 1], fill=255)
    canvas.paste(circ_img, (1376, 622), cmask)
    ImageDraw.Draw(canvas).ellipse([1376, 622, 1376 + circ_s, 622 + circ_s], outline=EMERALD, width=4)

    # Favicon scale strip (64px, 48px, 32px, 16px scaled up with label)
    fx = 1612
    for sz in (128, 96, 64, 32):
        fy = 710 - sz // 2
        _paste_squircle(canvas, icon_sq, fx, fy, sz, EMERALD)
        d = ImageDraw.Draw(canvas)
        lbl = f"{sz // 2}px"
        lw = d.textlength(lbl, font=f_small)
        d.text((fx + sz / 2 - lw / 2, 834), lbl, font=f_small, fill=MUTED)
        fx += sz + 44

    d = ImageDraw.Draw(canvas)
    d.text((926, 834), "App Icon", font=f_small, fill=MUTED)
    d.text((1170, 834), "Light UI", font=f_small, fill=MUTED)
    d.text((1416, 834), "Avatar", font=f_small, fill=MUTED)

    # Color Palette card
    d.text((2302, 552), "BRAND PALETTE", font=f_eyebrow, fill=CYAN_SOFT)
    swatches = [
        ("Obsidian", "#05080F", BG),
        ("Aegis Emerald", "#22C55E", EMERALD),
        ("Cyber Cyan", "#06B6D4", CYAN),
        ("ERTech Orange", "#FF5A1F", ORANGE),
    ]
    sy = 618
    for name, hx, col in swatches:
        d.rounded_rectangle([2302, sy, 2386, sy + 52], radius=12, fill=(*col, 255), outline=(148, 163, 184, 90), width=2)
        d.text((2410, sy + 6), name, font=f_lbl, fill=TEXT)
        hxw = d.textlength(hx, font=f_mono)
        d.text((3038 - hxw, sy + 10), hx, font=f_mono, fill=MUTED)
        sy += 68

    out = ASSETS_DIR / "brand-showcase.png"
    canvas.resize((1600, 520), Image.Resampling.LANCZOS).convert("RGB").save(out, "PNG", optimize=True)
    return out


def build_all(master_path: Path) -> None:
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    raw = Image.open(master_path).convert("RGBA")
    sq = _square_center_crop(raw)

    # Full-bleed icon kit (PWA, Apple touch, static icon, GitHub showcase icon)
    sq_512 = sq.resize((512, 512), Image.Resampling.LANCZOS)
    sq_512.save(STATIC_DIR / "aegisshield-icon.png", "PNG", optimize=True)
    sq_512.save(STATIC_DIR / "icon-512.png", "PNG", optimize=True)
    sq_512.save(ASSETS_DIR / "aegisshield-icon-512.png", "PNG", optimize=True)
    sq.resize((192, 192), Image.Resampling.LANCZOS).save(STATIC_DIR / "icon-192.png", "PNG", optimize=True)
    sq.resize((180, 180), Image.Resampling.LANCZOS).save(STATIC_DIR / "apple-touch-icon.png", "PNG", optimize=True)

    # Rounded multi-size favicon.ico
    fav_256 = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    fav_256.paste(sq.resize((256, 256), Image.Resampling.LANCZOS), (0, 0), _rounded_mask(256, 56))
    fav_256.save(
        STATIC_DIR / "favicon.ico",
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    showcase = build_brand_showcase(sq)
    print(f"BUILT_ICON_KIT: web/static/(aegisshield-icon.png, icon-512.png, icon-192.png, apple-touch-icon.png, favicon.ico)")
    print(f"BUILT_SHOWCASE: {showcase} ({showcase.stat().st_size:,} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build AegisShield standalone icon kit & brand showcase sheet")
    parser.add_argument("--master", required=True, help="Path to master 1:1 security icon image")
    args = parser.parse_args()
    build_all(Path(args.master))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
