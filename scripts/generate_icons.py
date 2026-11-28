"""Generate RustNote icons. Requires Pillow: python -m pip install Pillow."""

from io import BytesIO
from pathlib import Path
import struct

from PIL import Image, ImageDraw


ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
SIZES = (16, 32, 64, 128, 256, 512, 1024)


def make_icon() -> Image.Image:
    image = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    # The rust-colored tile remains recognizable at small Windows icon sizes.
    draw.rounded_rectangle((36, 36, 988, 988), radius=218, fill="#B95735")
    draw.rounded_rectangle((70, 70, 954, 954), radius=184, fill="#D77B4E")

    # A single cream sheet and dark spine form the notebook silhouette.
    draw.rounded_rectangle((226, 146, 810, 876), radius=65, fill="#FFF2D9")
    draw.rounded_rectangle((226, 146, 333, 876), radius=51, fill="#253444")
    draw.rectangle((282, 146, 333, 876), fill="#253444")
    for top in (249, 382, 515, 648):
        draw.rounded_rectangle((409, top, 696, top + 36), radius=18, fill="#B95735")
    draw.rounded_rectangle((409, 781, 582, 813), radius=16, fill="#253444")
    return image


def png_bytes(image: Image.Image, size: int) -> bytes:
    output = BytesIO()
    image.resize((size, size), Image.Resampling.LANCZOS).save(output, format="PNG")
    return output.getvalue()


def write_icns(image: Image.Image) -> None:
    # Apple icon family members are PNG encoded for modern macOS.
    types = {16: b"icp4", 32: b"icp5", 64: b"icp6", 128: b"ic07",
             256: b"ic08", 512: b"ic09", 1024: b"ic10"}
    members = [kind + struct.pack(">I", len(data) + 8) + data
               for size, kind in types.items()
               for data in (png_bytes(image, size),)]
    body = b"".join(members)
    (ASSETS / "rustnote.icns").write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)


def main() -> None:
    ASSETS.mkdir(exist_ok=True)
    icon = make_icon()
    icon.resize((256, 256), Image.Resampling.LANCZOS).save(ASSETS / "rustnote.png")
    icon.save(ASSETS / "rustnote.ico", format="ICO", sizes=[(s, s) for s in SIZES if s <= 256])
    write_icns(icon)


if __name__ == "__main__":
    main()
