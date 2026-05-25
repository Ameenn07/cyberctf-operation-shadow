from PIL import Image
import struct

img = Image.open("stego_hard.png").convert("RGB")

# Step 1: read the XOR key out of the PNG tEXt metadata Comment chunk
meta = Image.open("stego_hard.png").info
key = meta.get("Comment", "").split("xor_key:")[-1].strip().encode()
print(f"XOR key recovered from PNG metadata: {key.decode()!r}")

# Step 2: extract LSBs of the red channel (same as stego1)
pixels = list(img.getdata())
bits = [px[0] & 1 for px in pixels]
raw = bytes(
    int(''.join(map(str, bits[i:i+8])), 2)
    for i in range(0, len(bits) - 7, 8)
)
length = struct.unpack(">I", raw[:4])[0]
xored = raw[4:4+length]

# Step 3: XOR-decrypt with the recovered key
flag = bytes(xored[i] ^ key[i % len(key)] for i in range(len(xored)))
print(f"Recovered length: {length} bytes")
print(f"Flag: {flag.decode()}")
