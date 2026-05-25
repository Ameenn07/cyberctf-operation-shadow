# CyberCTF — Operation Shadow

**Live URL:** https://ctf-evergreen-brook-5295.fly.dev

---

## Description

CyberCTF — Operation Shadow is a narrative-driven Capture The Flag challenge built for COMP50003 Cyber Security 2. Players take on the role of an operative uncovering a covert adversary network called "Operation Shadow" — each solved challenge reveals a piece of intelligence that points to the next. The CTF covers **5 categories**, **10 challenges** (2 per category, Medium + Hard), and is built with Flask + Flask-SocketIO.

All flags follow the format `CTF{...}`.

---

## Access Instructions

1. Open **https://ctf-evergreen-brook-5295.fly.dev** in any browser.
2. Register with any username — no special credentials or invite codes are needed.
3. Challenges are available immediately after registering.

---

## Challenge Categories & Challenges

| # | Title | Category | Difficulty |
|---|-------|----------|------------|
| 1 | Cookie Monster | Session Hijacking | Medium |
| 2 | JWT Jailbreak | Session Hijacking | Hard |
| 3 | Wiener's Gambit | Cryptography | Medium |
| 4 | Tiny Exponent | Cryptography | Hard |
| 5 | Hidden in Plain Sight | Steganography | Medium |
| 6 | Double Concealment | Steganography | Hard |
| 7 | SecureBot | AI & ML Security | Medium |
| 8 | WAF Whisperer | AI & ML Security | Hard |
| 9 | Printf Pandora | Binary Exploitation | Medium |
| 10 | Stack Smash | Binary Exploitation | Hard |

---

## Submitting Flags

Navigate to any challenge page and type the flag into the **Submit Flag** box, then click Submit. A green confirmation banner appears on a correct submission, and an "INTEL RECOVERED" box reveals the next narrative clue.

---

## Notes for Grading

### Binary Exploitation challenges — use the provided solve scripts

**Printf Pandora** (binary1) and **Stack Smash** (binary2) cannot be solved by typing payloads directly into the in-browser PTY. The payloads contain null bytes that are stripped by the terminal input layer. Use the provided Python solve scripts instead:

```bash
python3 solve_binary1.py   # Printf Pandora — format-string flag leak
python3 solve_binary2.py   # Stack Smash — buffer overflow ret-to-win
```

Both scripts connect to the live deployed instance by default. The flag output by each script can then be pasted into the Submit Flag box on the respective challenge page.

### Architecture offset difference (x86_64 vs arm64)

The deployed instance runs on **x86_64** Linux (Fly.io). Local macOS Apple Silicon runs **arm64**. The stack layout differs between architectures:

| Environment | Printf Pandora offset |
|-------------|----------------------|
| Deployed (x86_64) | `%7$s` |
| Local arm64 macOS | `%5$s` |

`solve_binary1.py` targets the deployed instance and uses offset 7. If running locally on arm64, change the offset to 5.

### Flag spoilers (for grading)

| Challenge | Flag |
|-----------|------|
| Cookie Monster | `CTF{c00k13_m0nst3r_rul3z}` |
| JWT Jailbreak | `CTF{jwt_w34k_k3y_pwn3d}` |
| Wiener's Gambit | `CTF{w13n3r_4tt4ck_sm4ll_d}` |
| Tiny Exponent | `CTF{cub3_r00t_rsa_3xpl01t}` |
| Hidden in Plain Sight | `CTF{lsb_h1dd3n_m3ss4g3}` |
| Double Concealment | `CTF{mult1_l4y3r_st3g4n0}` |
| SecureBot | `CTF{pr0mpt_1nj3ct10n_w1n}` |
| WAF Whisperer | `CTF{4dv3rs4r14l_w4f_byp4ss}` |
| Printf Pandora | `CTF{f0rm4t_str1ng_g0t_l34k3d}` |
| Stack Smash | `CTF{buff3r_0v3rfl0w_rip_r3t}` |

---

## Local Setup

### 1. Clone the repository

```bash
git clone https://github.com/Ameenn07/cyberctf-operation-shadow.git
cd cyberctf-operation-shadow
```

### 2. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 3. Generate challenge assets (one-time)

```bash
python3 setup_crypto.py   # computes RSA/Wiener params and patches config.py
python3 setup_ml.py       # trains sklearn WAF model → static/files/waf_model.pkl
python3 setup_stego.py    # generates stego_medium.png and stego_hard.png
```

### 4. Compile C binaries

```bash
cd c_programs && make && cd ..
```

### 5. Run the server

```bash
python3 app.py
```

The site is available at **http://localhost:5001**.

> **Note:** Exploit offsets differ between x86_64 and arm64. On local arm64 macOS, Printf Pandora uses `%5$s`; the deployed x86_64 instance uses `%7$s`.

---

## Architecture

```
ctf/
├── app.py                     Flask app + Socket.IO WebSocket PTY
├── config.py                  Flags, JWT secret, RSA/Wiener params
├── challenges/
│   ├── session.py             Cookie & JWT logic
│   ├── crypto_chall.py        Wiener's attack & RSA helpers
│   └── ai_ml.py              Prompt injection & WAF classifier
├── c_programs/
│   ├── format_string.c        Vulnerable printf binary (Printf Pandora)
│   └── buffer_overflow.c      Vulnerable gets() binary (Stack Smash)
├── setup_crypto.py            Generates Wiener/RSA params
├── setup_ml.py                Trains sklearn WAF model
├── setup_stego.py             Embeds flags into PNG files
├── solve_binary1.py           Solve script — Printf Pandora
├── solve_binary2.py           Solve script — Stack Smash
├── templates/                 Jinja2 HTML templates
└── static/                    CSS, JS (xterm.js), challenge files
```
