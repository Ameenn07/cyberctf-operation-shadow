import math
from config import FLAGS, WIENER_N, WIENER_E, WIENER_C, RSA_N, RSA_E, RSA_C

# ── RSA small-d (Wiener's Attack) ────────────────────────────────────────────

WIENER_PARAMS = {
    "n": str(WIENER_N),
    "e": str(WIENER_E),
    "c": str(WIENER_C),
}


def check_crypto1(answer: str) -> tuple:
    """Accept the flag or the raw decrypted plaintext bytes as hex or utf-8."""
    ans = answer.strip()
    if ans == FLAGS["crypto1"]:
        return FLAGS["crypto1"], None
    # Also accept the inner part without CTF{} wrapper
    inner = FLAGS["crypto1"].replace("CTF{", "").replace("}", "")
    if ans.lower() == inner.lower():
        return FLAGS["crypto1"], None
    return None, "Incorrect. Hint: use Wiener's continued-fraction attack to recover d, then decrypt."


# ── RSA small-e (e=3, no padding) ────────────────────────────────────────────
# Pre-computed at setup time by setup_crypto.py and stored here.
# Values below are placeholders; run `python setup_crypto.py` once.

RSA_PARAMS = {
    "n": str(RSA_N),
    "e": RSA_E,
    "c": str(RSA_C),
}


def integer_cube_root(n: int) -> int:
    """Integer cube root via Newton's method."""
    if n < 0:
        return -integer_cube_root(-n)
    if n == 0:
        return 0
    x = int(round(n ** (1 / 3)))
    # Adjust for floating-point imprecision
    for candidate in (x - 2, x - 1, x, x + 1, x + 2):
        if candidate >= 0 and candidate ** 3 == n:
            return candidate
    return x


def check_crypto2(answer: str) -> tuple:
    if answer.strip() == FLAGS["crypto2"]:
        return FLAGS["crypto2"], None
    return None, "Incorrect. Hint: take the integer cube root of c, then convert to bytes."
