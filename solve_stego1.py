from PIL import Image
import struct

# Open the stego image and force RGB mode in case it's palette-indexed
img = Image.open("stego_medium.png").convert("RGB")
pixels = list(img.getdata())

# Extract the LSB of the red channel from every pixel
bits = [px[0] & 1 for px in pixels]

# Group bits into bytes (MSB first)
raw = bytes(
    int(''.join(map(str, bits[i:i+8])), 2)
    for i in range(0, len(bits) - 7, 8)
)

# First 4 bytes = big-endian length of the payload
length = struct.unpack(">I", raw[:4])[0]
flag = raw[4:4+length].decode()
print(f"Recovered length: {length} bytes")
print(f"Flag: {flag}")
