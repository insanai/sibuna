#set page(width: auto, height: auto, margin: 8pt, fill: white)
#set text(font: "Noto Sans", size: 8.8pt, fill: rgb("#20352f"))

#let ink = rgb("#20352f")
#let quiet = rgb("#55665e")
#let green = rgb("#176a4b")
#let pale = rgb("#e7eee4")
#let slate = rgb("#3d5d70")
#let slate-soft = rgb("#e8eff2")
#let rule = rgb("#c3cec0")

#let bar(label, val, maxv, col, bg) = {
  let pct = calc.min(100%, val / maxv * 100%)
  grid(
    columns: (132pt, 1fr, 44pt),
    gutter: 6pt,
    align: (left + horizon, left + horizon, right + horizon),
    text(size: 8.4pt, label),
    box(width: 100%, height: 11pt, fill: bg, radius: 2pt,
      box(width: pct, height: 11pt, fill: col, radius: 2pt)),
    text(font: "DejaVu Sans Mono", size: 8.2pt, weight: "semibold", fill: col, str(val) + " us"),
  )
}

#block(width: 430pt)[
  #text(weight: "semibold", size: 9.5pt, fill: ink)[RFC 10024 Wire Share Sizes (`X25519MLKEM768`, code point `0x11EC`)]
  #v(4pt)
  #table(
    columns: (96pt, 1fr, 84pt, 58pt),
    align: (left + horizon, center + horizon, center + horizon, right + horizon),
    inset: (x: 6pt, y: 5pt),
    stroke: 0.5pt + rule,
    fill: (x, y) => if y == 0 { rgb("#f7f6f1") } else if x == 1 { pale } else if x == 2 { slate-soft } else { white },
    table.header([*Flight*], [*Post-Quantum Half*], [*Classical Half*], [*Total*]),
    [ClientHello share], [`ML-KEM-768` ek (1,184 B)], [`X25519` (32 B)], [*1,216 B*],
    [ServerHello share], [`ML-KEM-768` ct (1,088 B)], [`X25519` (32 B)], [*1,120 B*],
    [Combined secret], [`ML-KEM-768` SS (32 B)], [`X25519` SS (32 B)], [*64 B*],
  )

  #v(10pt)
  #text(weight: "semibold", size: 9.5pt, fill: ink)[Measured Handshake Cost (1 Core, AMD Ryzen 9 5950X, SID 0035)]
  #v(5pt)
  #bar("Server exchange (X25519)", 47, 410, slate, slate-soft)
  #v(3pt)
  #bar("Server exchange (Hybrid)", 118, 410, green, pale)
  #v(5pt)
  #bar("Client exchange (X25519)", 47, 410, slate, slate-soft)
  #v(3pt)
  #bar("Client exchange (Hybrid)", 197, 410, green, pale)
  #v(5pt)
  #bar("Whole TLS 1.3 (X25519)", 158, 410, slate, slate-soft)
  #v(3pt)
  #bar("Whole TLS 1.3 (Hybrid)", 391, 410, green, pale)
  #v(5pt)
  #text(size: 7.8pt, fill: quiet)[
    Mean over 2,000 key exchanges and 1,000 full in-memory TLS 1.3 handshakes with an ECDSA P-256 certificate. Server work increases by about 71 microseconds per new TLS session.
  ]
]
