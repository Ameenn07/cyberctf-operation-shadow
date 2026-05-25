"""
Generate RSA parameters for both crypto challenges and patch config.py.

Run once:  python setup_crypto.py

Crypto1 — Wiener's attack (small d): d < N^0.25 / 3, 512-bit N
Crypto2 — Small public exponent (e=3, no padding): m^3 < N
"""
import sympy
import math

# ── Crypto1: Wiener's attack (small private exponent) ────────────────────────
print("=== Crypto1: Wiener's Attack ===")
WIENER_FLAG = b"CTF{w13n3r_4tt4ck_sm4ll_d}"
mw = int.from_bytes(WIENER_FLAG, "big")

import random, re, pathlib

random.seed(1337)
while True:
    pw = sympy.randprime(2**255, 2**256)
    qw = sympy.randprime(2**255, 2**256)
    if pw == qw:
        continue
    Nw = pw * qw
    phi_w = (pw - 1) * (qw - 1)
    dw = sympy.randprime(2**63, 2**64)
    try:
        ew = sympy.mod_inverse(dw, phi_w)
    except Exception:
        continue
    if ew < 2**200:
        continue
    cw = pow(mw, ew, Nw)
    if pow(cw, dw, Nw) == mw:
        print(f"N = {Nw}")
        print(f"e = {ew}")
        print(f"d = {dw}  ({dw.bit_length()} bits)  [KEEP SECRET]")
        print(f"c = {cw}")
        assert dw < Nw**0.25 / 3, "Wiener condition not met!"
        print("[+] Wiener condition d < N^0.25/3 verified ✓\n")
        break

cfg = pathlib.Path("config.py").read_text()
cfg = re.sub(r"WIENER_N\s*=\s*\d+", f"WIENER_N = {Nw}", cfg)
cfg = re.sub(r"WIENER_E\s*=\s*\d+", f"WIENER_E = {ew}", cfg)
cfg = re.sub(r"WIENER_C\s*=\s*\d+", f"WIENER_C = {cw}", cfg)
pathlib.Path("config.py").write_text(cfg)
print("[+] config.py patched with WIENER_N, WIENER_E, WIENER_C\n")

# ── Crypto2: small public exponent (e=3, no padding) ─────────────────────────
print("=== Crypto2: Small Public Exponent (e=3) ===")
FLAG = b"CTF{cub3_r00t_rsa_3xpl01t}"

m = int.from_bytes(FLAG, "big")
print(f"m = {m}  ({m.bit_length()} bits)")
print(f"m^3 needs {(m.bit_length()*3)} bits — n must be larger than this")

# Generate two primes whose product n > m^3
bits_needed = m.bit_length() * 3 + 32   # add headroom
p_bits = bits_needed // 2 + 1
q_bits = bits_needed - p_bits + 1

p = sympy.nextprime(2 ** p_bits + 1)
q = sympy.nextprime(2 ** q_bits + 3)
n = p * q
e = 3
c = pow(m, e, n)

print(f"\np = {p}")
print(f"q = {q}")
print(f"n = {n}")
print(f"c = {c}")

# Verify: integer cube root of c == m
cube_root = round(c ** (1/3))
for adj in range(-5, 6):
    if (cube_root + adj) ** 3 == c:
        assert cube_root + adj == m, "cube root sanity check failed"
        print("\n[+] Cube-root attack verified: cbrt(c) == m  ✓")
        break
else:
    # m^3 may be reduced mod n; attack works only if m^3 < n
    if m**3 < n:
        print("[+] m^3 < n confirmed — no modular reduction, attack works ✓")
    else:
        print("[!] m^3 >= n — regenerate with larger primes")

cfg = pathlib.Path("config.py").read_text()
cfg = re.sub(r"RSA_N\s*=\s*\d+", f"RSA_N = {n}", cfg)
cfg = re.sub(r"RSA_C\s*=\s*\d+", f"RSA_C = {c}", cfg)
pathlib.Path("config.py").write_text(cfg)
print("[+] config.py patched with real RSA_N and RSA_C")
