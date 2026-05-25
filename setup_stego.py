"""Generate the two steganography PNG files placed in static/files/."""
import os
import struct
from PIL import Image, PngImagePlugin

OUT_DIR = os.path.join(os.path.dirname(__file__), "static", "files")
os.makedirs(OUT_DIR, exist_ok=True)

FLAG1 = b"CTF{lsb_h1dd3n_m3ss4g3}"
FLAG2 = b"CTF{mult1_l4y3r_st3g4n0}"
XOR_KEY = b"STEGKEY"          # hidden in EXIF/PNG comment for challenge 2
IMG_SIZE = 300                  # 300×300 pixels — plenty of room


def bits_from_bytes(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def embed_lsb(img: Image.Image, payload: bytes, channel: int = 0) -> Image.Image:
    """Embed payload bits into the LSB of one channel (0=R,1=G,2=B)."""
    pixels = list(img.getdata())
    bits = list(bits_from_bytes(payload))
    # Prepend 4-byte length header
    length_bits = list(bits_from_bytes(struct.pack(">I", len(payload))))
    all_bits = length_bits + bits

    if len(all_bits) > len(pixels):
        raise ValueError("Image too small for payload")

    new_pixels = []
    for i, px in enumerate(pixels):
        px = list(px)
        if i < len(all_bits):
            px[channel] = (px[channel] & 0xFE) | all_bits[i]
        new_pixels.append(tuple(px))

    out = Image.new(img.mode, img.size)
    out.putdata(new_pixels)
    return out


# ── Challenge 1: LSB in red channel ──────────────────────────────────────────
img1 = Image.new("RGB", (IMG_SIZE, IMG_SIZE), (200, 150, 100))
# Add some visual noise so it looks like a real photo
import random
random.seed(42)
px1 = [(random.randint(180, 220), random.randint(130, 170), random.randint(80, 120))
       for _ in range(IMG_SIZE * IMG_SIZE)]
img1.putdata(px1)

img1 = embed_lsb(img1, FLAG1, channel=0)  # R channel
img1.save(os.path.join(OUT_DIR, "stego_medium.png"))
print("[+] stego_medium.png written")

# ── Challenge 2: LSB in red channel, payload XOR'd with XOR_KEY ─────────────
def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(data[i] ^ key[i % len(key)] for i in range(len(data)))

img2 = Image.new("RGB", (IMG_SIZE, IMG_SIZE), (100, 180, 200))
px2 = [(random.randint(80, 120), random.randint(160, 200), random.randint(180, 220))
       for _ in range(IMG_SIZE * IMG_SIZE)]
img2.putdata(px2)

encrypted_flag2 = xor_bytes(FLAG2, XOR_KEY)
img2 = embed_lsb(img2, encrypted_flag2, channel=0)

# Embed XOR key in PNG tEXt metadata chunk
meta = PngImagePlugin.PngInfo()
meta.add_text("Comment", f"xor_key:{XOR_KEY.decode()}")
img2.save(os.path.join(OUT_DIR, "stego_hard.png"), pnginfo=meta)
print("[+] stego_hard.png written  (XOR key in PNG Comment metadata)")
print(f"    XOR key = {XOR_KEY.decode()!r}")
