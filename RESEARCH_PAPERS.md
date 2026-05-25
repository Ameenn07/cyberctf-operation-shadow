# Research Paper Reference — COMP50003 CTF Assignment

Two papers per category (published 2022–2024), directly tied to each challenge.

---

## 1. Session Hijacking

### Paper 1 — Cookie Crumbles: Breaking and Fixing Web Session Integrity
- **Authors:** Marco Squarcina, Pedro Adão, Lorenzo Veronese, Matteo Maffei
- **Venue:** 32nd USENIX Security Symposium, Anaheim CA, 2023
- **DOI/Link:** https://www.usenix.org/conference/usenixsecurity23/presentation/squarcina
- **Ties to:** Challenge 1 (Cookie Monster — base64 cookie role escalation)

**Summary:**
The paper performs a cross-browser evaluation of cookie integrity attacks
stemming from implementation and specification inconsistencies across Chrome,
Firefox, and Safari. It audited the top 13 web frameworks and found session
integrity vulnerabilities in 9 of them, resulting in 12 CVEs (including
CVE-2022-31629 in PHP and CVE-2023-23934 in Werkzeug).

- *Problem:* Cookies' Secure, HttpOnly, and SameSite flags are inconsistently
  enforced, allowing attackers to strip or forge cookie values.
- *Methodology:* Systematic browser testing with a purpose-built test suite;
  cross-layer analysis of HTTP vs. framework-level cookie handling.
- *Context:* Attack — demonstrates how session tokens can be hijacked or
  tampered even over HTTPS by exploiting missing or weak flag enforcement.
- *Significance:* Directly motivates the Cookie Monster challenge: the cookie
  holds role information in plaintext base64, with no integrity protection,
  making role escalation trivial — exactly the class of flaw the paper exposes.

---

### Paper 2 — Web Platform Threats: Automated Detection of Web Security Issues With WPT
- **Authors:** Pedro Bernardo, Lorenzo Veronese, Valentino Dalla Valle, Stefano Calzavara, Marco Squarcina, Pedro Adão, Matteo Maffei
- **Venue:** 33rd USENIX Security Symposium, 2024
- **DOI/Link:** https://www.usenix.org/conference/usenixsecurity24/presentation/bernardo
- **Ties to:** Challenge 2 (JWT Jailbreak — weak HS256 secret)

**Summary:**
Presents a framework that automatically detects client-side web security
vulnerabilities by collecting browser execution traces from the Web Platform
Tests (WPT) suite and matching them against formally expressed security
invariants. Evaluated against Firefox, Chromium, and Safari, it discovered
violations in 104 tests and produced 8 disclosures plus one CVE.

- *Problem:* Client-side security mechanisms (cookies, tokens, headers) are
  inconsistently implemented across browsers; manual auditing does not scale.
- *Methodology:* Formal Web invariants expressed in first-order logic + automated
  WPT trace collection + violation detection across browser engines.
- *Context:* Defense/detection — large-scale automated discovery of session
  management weaknesses before they reach production.
- *Significance:* The JWT Jailbreak challenge demonstrates a session management
  weakness (HS256 token with a trivially guessable secret) that falls squarely
  within the class of client-side token integrity flaws this paper's automated
  framework is designed to surface and report at scale.

---

## 2. Cryptography

### Paper 1 — Practical Attacks on Small Private Exponent RSA: New Records and New Insights
- **Authors:** Yansong Feng, Zhen Liu, Yanbin Pan
- **Venue:** Designs, Codes and Cryptography, Springer Nature, 2023
- **DOI/Link:** https://link.springer.com/article/10.1007/s10623-023-01295-5
- **Ties to:** Challenge 3 (Wiener's Gambit — RSA small-d Wiener's attack)

**Summary:**
Establishes new practical attack records against RSA with a small *private*
exponent d, using a binary-search approach over most-significant bits of the
prime factors combined with the Herrmann-May lattice method. The paper shows
that the classical Wiener bound (d < N^0.25 / 3) remains fully exploitable and
extends prior results toward the theoretical limit d ≤ N^0.292.

- *Problem:* RSA implementations that use a small d to speed up decryption
  (e.g., on embedded devices) expose the private key to polynomial-time
  continued-fraction and lattice attacks.
- *Methodology:* Wiener's original continued-fraction attack on e/N to recover
  convergents k/d; extended by Herrmann-May lattice reduction for d up to N^0.292.
- *Context:* Attack — demonstrates that any deployment with d < N^0.25 / 3 is
  completely broken, regardless of key size.
- *Significance:* Directly grounds the Wiener's Gambit challenge: the private
  key d is 64-bit against a 512-bit N, well within Wiener's bound, and
  recoverable using the continued-fraction algorithm described in this paper.

---

### Paper 2 — Small Public Exponent Brings More: Improved Partial Key Exposure Attacks Against RSA
- **Authors:** Yansong Feng, Zhen Liu, Abderrahmane Nitaj, Yanbin Pan
- **Venue:** IACR ePrint Archive, 2024
- **DOI/Link:** https://eprint.iacr.org/2024/1329
- **Ties to:** Challenge 4 (Tiny Exponent — RSA e=3 cube-root attack)

**Summary:**
Improves partial private-key exposure attacks against RSA when the public
exponent e is small. The paper reduces the number of leaked bits required to
mount the attack by log₂(e) bits compared to prior results, demonstrating that
small-e RSA is significantly weaker than previously believed even with partial
key knowledge.

- *Problem:* Small public exponents (e.g., e=3) in RSA dramatically reduce
  the attacker's search space; even partial key knowledge is enough for
  full key recovery.
- *Methodology:* Coppersmith's method and lattice-based cryptanalysis to solve
  univariate modular polynomial equations over short unknowns.
- *Context:* Attack — practical key-recovery when e is small and the message
  is short (m³ < N means no modular reduction occurs, so c = m³ exactly).
- *Significance:* Directly validates the Tiny Exponent challenge: with e=3 and
  no padding, the integer cube root of c recovers the plaintext — the same
  algebraic weakness this paper formalises and extends.

---

## 3. Steganography

### Paper 1 — Provably Secure Robust Image Steganography
- **Authors:** Xuanyu Zhang, Jiwen Yu, Guanlin Li, et al.
- **Venue:** IEEE Transactions on Multimedia, 2023
- **DOI/Link:** https://dl.acm.org/doi/10.1109/TMM.2023.3330098
- **Ties to:** Challenge 5 (Hidden in Plain Sight — LSB in red channel)

**Summary:**
Proposes a formal security model for image steganography and introduces a
provably secure scheme that maintains high embedding capacity while resisting
steganalysis. The paper formalises the threat model where an adversary attempts
to distinguish stego-images from clean ones using statistical analysis.

- *Problem:* Classical LSB steganography is statistically detectable because
  embedding data into LSBs creates subtle but measurable pixel-value
  distribution anomalies.
- *Methodology:* Theoretical security proofs + empirical evaluation against
  SRM, GFR, and deep-learning steganalysis tools.
- *Context:* Defense — establishes what makes steganography secure and why
  naive LSB embedding is forensically weak.
- *Significance:* The Hidden in Plain Sight challenge deliberately uses naive
  single-channel LSB — the class of scheme this paper proves is insecure —
  making it educationally valid to include as a detectable/extractable challenge.

---

### Paper 2 — Joint Steganography and Encryption Techniques for Security Enhancement Using Deep Learning Models
- **Authors:** Multiple authors (ACM IVSP 2024)
- **Venue:** 2024 6th International Conference on Image, Video and Signal Processing (IVSP), ACM
- **DOI/Link:** https://dl.acm.org/doi/10.1145/3655755.3655778
- **Ties to:** Challenge 6 (Double Concealment — LSB + XOR with metadata key)

**Summary:**
Explores combining steganography with encryption (specifically XOR and AES
variants) to create multi-layer hidden data schemes that resist both visual
inspection and algorithmic steganalysis.

- *Problem:* Single-layer steganography is insufficient; combining with
  encryption creates a two-factor secrecy requirement (you need both the
  extraction algorithm and the key).
- *Methodology:* Layer 1 — pixel-level LSB embedding; Layer 2 — XOR
  encryption of the embedded payload using a shared key.
- *Context:* Defense — demonstrates how layering improves steganographic
  security.
- *Significance:* Directly mirrors the Double Concealment challenge design:
  LSB extraction alone yields XOR-encrypted bytes; the key (hidden in PNG
  metadata) is the second factor required to recover the flag.

---

## 4. AI & ML Security

### Paper 1 — Prompt Injection Attack Against LLM-Integrated Applications
- **Authors:** Yi Liu, Gelei Deng, Yuekang Li, et al.
- **Venue:** arXiv preprint, 2023 (arXiv:2306.05499)
- **DOI/Link:** https://arxiv.org/abs/2306.05499
- **Ties to:** Challenge 7 (SecureBot — prompt injection bypass)

**Summary:**
Systematically deconstructs prompt injection attacks on real LLM-integrated
applications. Defines a taxonomy of attack types (direct vs. indirect
injection), identifies how system-prompt protections can be bypassed through
instruction override, and evaluates 10 real applications.

- *Problem:* LLM-integrated apps embed sensitive instructions/data in system
  prompts; user-supplied input can override or extract these instructions.
- *Methodology:* Black-box testing of production applications with structured
  injection templates ("ignore previous instructions", role-play prompts,
  delimiter injection).
- *Context:* Attack — demonstrates practical exfiltration of system prompt
  contents and behavioural override.
- *Significance:* The SecureBot challenge simulates exactly this: an AI with
  a system prompt containing the flag, protected by keyword filters that can
  be bypassed using the injection phrases documented in this paper.

---

### Paper 2 — Formalizing and Benchmarking Prompt Injection Attacks and Defenses
- **Authors:** Yupei Liu, Yuqi Jia, Runpeng Geng, et al.
- **Venue:** 33rd USENIX Security Symposium, 2024
- **DOI/Link:** https://www.usenix.org/conference/usenixsecurity24/presentation/liu-yupei
- **Ties to:** Challenge 8 (WAF Whisperer — ML WAF adversarial evasion)

**Summary:**
Provides a formal framework for evaluating prompt injection attacks and defences
across 5 attack strategies, 10 defences, 10 LLMs, and 7 tasks. Importantly,
it introduces the concept of "adversarial instruction injection" — embedding
malicious instructions within otherwise benign-looking content to defeat
content filters, paralleling adversarial ML evasion.

- *Problem:* ML-based filters (whether LLM guardrails or WAF classifiers)
  can be evaded by embedding malicious content within benign-looking context,
  causing misclassification.
- *Methodology:* Systematic benchmark; adversarial payload crafting with
  n-gram and semantic obfuscation.
- *Context:* Both attack and defense — quantifies failure modes of ML
  classifiers against adversarially constructed inputs.
- *Significance:* The WAF Whisperer challenge operationalises this: the
  TF-IDF character n-gram WAF is evaded by diluting SQLi metacharacters with
  benign surrounding text — the same technique formalised in this paper
  applied to a traditional ML classifier instead of an LLM.

---

## 5. Binary Exploitation

### Paper 1 — PwnMaster: Automatic Buffer Overflow and Format String Vulnerability Detection and Exploitation
- **Authors:** Florin Petrean et al.
- **Venue:** IEEE Conference Publication, May 2024
- **DOI/Link:** https://ieeexplore.ieee.org/document/10554220/
- **Ties to:** Challenge 9 (Printf Pandora — format string) + Challenge 10 (Stack Smash — buffer overflow)

**Summary:**
Presents PwnMaster, a fully automated tool for detecting and exploiting
buffer overflow and format string vulnerabilities in ELF binaries using
symbolic execution. The tool identifies vulnerable `printf(buf)` and `gets()`
patterns, then automatically generates working exploits using ret2libc and
GOT-overwrite techniques.

- *Problem:* Format string (`printf(user_input)`) and stack buffer overflow
  (`gets()`, `strcpy()`) vulnerabilities remain widespread in C codebases
  and are difficult to detect automatically.
- *Methodology:* Static analysis for vulnerable call sites → symbolic
  execution for exploit path discovery → automated payload generation.
- *Context:* Attack/automation — demonstrates that these vulnerabilities are
  exploitable at scale, not just in CTFs.
- *Significance:* Both binary challenges use the exact vulnerability patterns
  PwnMaster targets: `printf(buf)` in Printf Pandora and `gets(buf)` in
  Stack Smash, compiled without stack canaries — mirroring the paper's
  threat model.

---

### Paper 2 — PBAEG: Combine-Vulnerabilities AEG to Defeat Protection Mechanisms
- **Authors:** Multiple authors
- **Venue:** Cybersecurity (Springer Nature), 2024
- **DOI/Link:** https://link.springer.com/article/10.1186/s42400-024-00322-9
- **Ties to:** Challenge 10 (Stack Smash — buffer overflow ret-to-win)

**Summary:**
Introduces PBAEG (Protection Bypass Automatic Exploit Generator), which
combines stack overflow and format string vulnerabilities to defeat modern
binary protections (ASLR, stack canaries, PIE) in GCC-compiled binaries.
The paper demonstrates that even with all protections enabled, chaining
vulnerability types yields working exploits.

- *Problem:* Modern compilers enable all mitigations by default (SSP, PIE,
  ASLR, NX), making single-vulnerability exploits harder — but combining
  a format string leak with a buffer overflow bypasses them.
- *Methodology:* Two-stage exploit: use format string to leak ASLR base
  address, then use the leaked address to craft a precise buffer overflow ROP
  chain.
- *Context:* Attack — automated exploit chaining against hardened binaries.
- *Significance:* Stack Smash deliberately prints the `win()` address at
  runtime (simulating an ASLR leak) — replicating Stage 1 of PBAEG's
  methodology so students can focus on Stage 2 (crafting the overflow
  payload) without needing a full leak exploit.

---

## Quick Reference Table

| Category | Challenge | Paper | Venue | Year |
|----------|-----------|-------|-------|------|
| Session Hijacking | Cookie Monster (Med) | Cookie Crumbles | USENIX Security | 2023 |
| Session Hijacking | JWT Jailbreak (Hard) | Automated Detection of Web Security Issues | USENIX Security | 2024 |
| Cryptography | Wiener's Gambit (Med) | Practical Attacks on Small Private Exponent RSA | Springer | 2023 |
| Cryptography | Tiny Exponent (Hard) | Small Public Exponent Brings More | IACR ePrint | 2024 |
| Steganography | Hidden in Plain Sight (Med) | Provably Secure Robust Image Steganography | IEEE TMM | 2023 |
| Steganography | Double Concealment (Hard) | Joint Steganography and Encryption | ACM IVSP | 2024 |
| AI & ML Security | SecureBot (Med) | Prompt Injection Attack Against LLM Apps | arXiv | 2023 |
| AI & ML Security | WAF Whisperer (Hard) | Formalizing and Benchmarking Prompt Injection | USENIX Security | 2024 |
| Binary Exploitation | Printf Pandora (Med) + Stack Smash (Hard) | PwnMaster | IEEE | 2024 |
| Binary Exploitation | Stack Smash (Hard) | PBAEG | Springer Cybersecurity | 2024 |
