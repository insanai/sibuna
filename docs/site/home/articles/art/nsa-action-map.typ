#set page(width: auto, height: auto, margin: 6pt, fill: white)
#set text(font: "Noto Sans", size: 9pt, fill: rgb("#20352f"))
#set par(leading: 0.5em)

#let badge(bg, fg, label) = box(
  fill: bg,
  stroke: 0.6pt + fg,
  radius: 3pt,
  inset: (x: 4pt, y: 2pt),
  text(size: 7.5pt, weight: "semibold", fill: fg, label),
)

#let ready = badge(rgb("#e2f1e4"), rgb("#176a4b"), "Ready today")
#let partial = badge(rgb("#fbf4e4"), rgb("#8f5512"), "Partial")
#let outside = badge(rgb("#f9e9e3"), rgb("#a3432b"), "Separate work")

#table(
  columns: (110pt, 185pt, 145pt),
  align: left + top,
  inset: (x: 8pt, y: 7pt),
  stroke: 0.5pt + rgb("#c3cec0"),
  fill: (_, y) => if y == 0 { rgb("#e7eee4") } else if calc.odd(y) { rgb("#fffffc") } else { rgb("#f7f6f1") },
  table.header(
    [*NSA Immediate Action*],
    [*What Sibuna covers today*],
    [*What stays separate*],
  ),
  [
    *1. Inventory crypto*\
    Map TLS, PKI, SSH, firmware and data lifetime.
  ],
  [
    #partial\
    Centralizes public and internal TLS endpoints in versioned Jlavi files; `show certs` and `show servers` list active issuers and pools.
  ],
  [
    Organization-wide asset catalog; logging the negotiated TLS group per request (open in SID 0035).
  ],
  [
    *2. Upgrade TLS transport*\
    Move traffic to TLS 1.3 with post-quantum key exchange and AES-256.
  ],
  [
    #ready\
    Offers `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384` by default on HTTPS, HTTP/3, worker TLS and outbound origin pools.
  ],
  [
    CNSA 2.0 `ML-KEM-1024` parameter set, hybrid-only enforcement and `sqlx` PostgreSQL TLS.
  ],
  [
    *3. Modernize PKI & CAs*\
    Prepare CNSA 2.0 CAs and automated issuance.
  ],
  [
    #partial\
    Automates ACME renewal (RFC 9773 ARI, fallback CAs, EAB) and runs a local internal CA with CRL for private names.
  ],
  [
    `ML-DSA-87` certificates once public CAs and browsers accept them.
  ],
  [
    *4. Firmware & hardware*\
    Quantum-resistant boot and code signing (`LMS` / `XMSS`).
  ],
  [
    #outside\
    Out of scope for a network edge proxy; Sibuna cannot re-sign device bootloaders.
  ],
  [
    Vendor firmware updates, hardware roots of trust, TPM/HSM procurement.
  ],
  [
    *5. Triage legacy assets*\
    Isolate and monitor systems that cannot upgrade yet.
  ],
  [
    #ready\
    Terminates hybrid TLS at the edge, protects legacy origins on loopback or private links, and adds WAF, rate limits and DDoS admission controls.
  ],
  [
    Eventual hardware replacement and FIPS 140 module validation where mandated.
  ],
)
