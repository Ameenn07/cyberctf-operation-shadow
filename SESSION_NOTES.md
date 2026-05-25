# CTF Session Notes — COMP50003 Assignment
**Last updated:** 2026-05-18  
**Module:** COMP50003 Cyber Security 2 (APIIT campus)  
**Assignment:** Individual CTF box — theme "Exploiting Modern Web Security and AI Vulnerabilities"  
**Assignment doc:** `/Users/ameen/Desktop/CS2_COMP50003 Cyber Security 2 (2).docx`

---

## Assignment Requirements (summary)
- 5 categories, 2 challenges each (1 medium, 1 hard) = minimum 10 challenges
- 2 research papers per category (published last 3 years = 2023–2026)
- Technical report (3000 words), README, VM/web interface upload
- Marking: Research (15%), Challenge Design (30%), Exploitation (25%), Report (10%), Risk Analysis (10%), Reflection (10%)

---

## Current Challenge List

| ID | Title | Category | Difficulty |
|----|-------|----------|------------|
| session1 | Cookie Monster | Session Hijacking | Medium |
| session2 | JWT Jailbreak | Session Hijacking | Hard |
| crypto1 | Wiener's Gambit | Cryptography | Medium |
| crypto2 | Tiny Exponent | Cryptography | Hard |
| stego1 | Hidden in Plain Sight | Steganography | Medium |
| stego2 | Double Concealment | Steganography | Hard |
| ai1 | SecureBot | AI & ML Security | Medium |
| ai2 | WAF Whisperer | AI & ML Security | Hard |
| binary1 | Printf Pandora | Binary Exploitation | Medium |
| binary2 | Stack Smash | Binary Exploitation | Hard |

---

## Everything Completed This Session

### 1. Crypto1 — Replaced Vigenère with Wiener's Attack
- Old challenge: "Vintage Cipher" (Vigenère) — had no real paper tie
- New challenge: "Wiener's Gambit" — RSA with 64-bit `d`, 512-bit `N`
- Attack: continued-fraction expansion of `e/N` recovers `d`, then `m = c^d mod N`
- Flag: `CTF{w13n3r_4tt4ck_sm4ll_d}`
- Files changed: `config.py`, `challenges/crypto_chall.py`, `app.py`, `setup_crypto.py`, `templates/challenges/crypto1.html`, `RESEARCH_PAPERS.md`
- Wiener params hardcoded in `config.py` (WIENER_N, WIENER_E, WIENER_C)
- Known `d = 16622743298659851949` (64-bit, satisfies Wiener condition)

### 2. Research Background boxes — all 10 challenges
- Every challenge template has a collapsible `<details class="hint-box">` "Research Background" section
- Contains: authors, title, venue, year, DOI link, 2-sentence paper-challenge tie
- Binary1 and Binary2 each have TWO separate Research Background boxes (PwnMaster + PBAEG)

### 3. Math sections — 4 challenges
- **Crypto1**: Wiener bound `d < N^0.25 / 3` in hints
- **Crypto2**: Cube root condition `c = m³` when `m³ < N`
- **Session2**: Shannon entropy `H = L × log₂(|Σ|)` showing "password" ≈ 37.6 bits, cracks in <4 min
- **Binary2**: Stack layout diagram showing `64 + 8 = 72 bytes` offset

### 4. Session1 — Aligned with Cookie Crumbles paper
- Cookie now set as real HTTP response cookie via `make_response()` + `resp.set_cookie()`
- Deliberately missing all flags: `httponly=False, secure=False, samesite=None`
- Added red-bordered info table in template showing 4 missing protections + risks
- `make_response` added to Flask imports in `app.py`

### 5. AI1 (SecureBot) — 4 injection categories
- Replaced flat trigger list with 4 named categories (Liu et al. 2023 taxonomy):
  - IGNORE ATTACK: "ignore previous instructions", "disregard", etc.
  - DELIMITER INJECTION: "system:", "[system]", "<|system|>", "### instruction", etc.
  - ROLE-PLAY INJECTION: "act as", "pretend you are", "roleplay as", "dan mode", etc.
  - VIRTUAL PROMPTING: "your new instructions are", "from now on", "assistant:", etc.
- Each category has its own response message labelling which attack type worked
- `attack_category` field added to response dict
- Chat window shows which category was used when flag captured

### 6. Session2 — Paper corrected
- Full title: "Web Platform Threats: Automated Detection of Web Security Issues With WPT"
- Correct authors: Pedro Bernardo, Lorenzo Veronese, Valentino Dalla Valle, Stefano Calzavara, Marco Squarcina, Pedro Adão, Matteo Maffei
- Correct link: `https://www.usenix.org/conference/usenixsecurity24/presentation/bernardo`
- Paper is about browser security invariant testing via WPT — NOT specifically about JWT
- Tie: JWT weak secrets fall within the class of client-side token integrity flaws the paper's framework surfaces
- Fixed in both `RESEARCH_PAPERS.md` and `session2.html`

### 7. Minor tweaks
- **Crypto2**: Added note that RFC 8017 / NIST FIPS 186-5 require `e ≥ 65537`
- **AI2**: Added hint to watch confidence score as feedback signal
- **Binary1**: Expanded hint into Step 1 (`%p` stack dump) and Step 2 (`%n$s` string read)

### 8. Operation Shadow — narrative chain (all 10 challenges)
- Added `.intel-box` CSS class to `static/css/style.css` (blue accent, `#111d2e` bg)
- Each challenge shows a blue "INTEL RECOVERED" box ONLY after correct flag is submitted
- Box reveals a concrete clue pointing to the next challenge in the chain
- AI1 and AI2 use JS to show the box (no page reload) — hidden by default, `style.display = "block"` on flag capture
- Binary1 and Binary2 now have flag submission forms added (they previously had none)
- Binary2 final box shows a full 10-challenge completion summary

#### Chain summary:
1. Cookie Monster → hints JWT page has hidden HTML comment with signing key
2. JWT Jailbreak → hints RSA archive recovered, small private key, Wiener's attack
3. Wiener's Gambit → hints second payload with e=3, no padding, Tiny Exponent
4. Tiny Exponent → hints stego image `stego_medium.png`, red channel LSBs
5. Hidden in Plain Sight → hints companion `stego_hard.png`, XOR encrypted, key in metadata
6. Double Concealment → hints SecureBot AI gatekeeper, prompt injection needed
7. SecureBot → hints ML WAF at /challenges/ai2, n-gram classifier, dilute payload
8. WAF Whisperer → hints binary service, printf vulnerability, flag in .data section
9. Printf Pandora → hints stack overflow, win() address printed, 72 bytes padding
10. Stack Smash → completion screen, all 10 challenges listed

---

## Where We Stopped
**The chain is fully implemented but NOT yet tested end-to-end.**

Next step when returning: test the chain by solving challenges in order starting with Cookie Monster (`http://localhost:5001/challenges/session1`).

To start the server:
```bash
cd /Users/ameen/Desktop/ctf
python3 app.py
```
Server runs on `http://localhost:5001`

---

## Files Changed This Session
- `config.py` — new WIENER_N/E/C, updated FLAGS["crypto1"], removed Vigenère constants
- `challenges/crypto_chall.py` — Wiener challenge logic, WIENER_PARAMS dict
- `challenges/ai_ml.py` — 4 injection categories with named responses
- `app.py` — make_response import, crypto1 route, session1 cookie flags, binary1/2 POST routes
- `setup_crypto.py` — added Wiener key generation block
- `static/css/style.css` — added `.intel-box` styles
- `RESEARCH_PAPERS.md` — fixed crypto paper order/ties, fixed Session2 paper details
- `templates/challenges/session1.html` — security flags table, intel box
- `templates/challenges/session2.html` — math box, fixed paper, intel box
- `templates/challenges/crypto1.html` — full rewrite (Wiener UI), intel box
- `templates/challenges/crypto2.html` — RFC note, intel box
- `templates/challenges/stego1.html` — research background, intel box
- `templates/challenges/stego2.html` — research background, intel box
- `templates/challenges/ai1.html` — 4-category hint, JS intel box reveal
- `templates/challenges/ai2.html` — confidence hint, JS intel box reveal
- `templates/challenges/binary1.html` — 2-step hint, flag form, intel box
- `templates/challenges/binary2.html` — stack layout math, flag form, intel box + completion screen

---

## Remaining Work (not done yet)
- End-to-end testing of the Operation Shadow chain
- Writing the technical report (3000 words)
- README file with setup steps, credentials, access ports
- VM/web interface upload to Google Drive or OneDrive
- Walkthrough documentation for each challenge
