:author: Vikrant Rathore
:pdf: article
:category: post-quantum cryptography
:tags: post-quantum cryptography, tls, nsa, load balancing, web application firewall
:draft: false
:date: 2026-12-03

Acting on the NSA Post-Quantum Advisory Today
=============================================

On 2 December 2026, the National Security Agency advised owners and operators of National Security Systems to start moving to post-quantum cryptography immediately, pointing to recent disclosures from frontier artificial intelligence companies alongside the long-standing threat of quantum computing. Replacing hardware roots of trust and code-signing hierarchies takes years, but moving public and internal network transport onto post-quantum key exchange is something we can put in production today by placing Sibuna in front of existing services.

.. image:: art/pq-transition-cover.svg
   :alt: Animated diagram showing browsers sending hybrid X25519MLKEM768 traffic to Sibuna Edge while a passive network recorder captures only opaque ciphertext. Sibuna terminates hybrid TLS and forwards traffic to modern hybrid origins and isolated legacy applications.

.. more::

Why the December advisory changes the schedule
----------------------------------------------

For the past couple of years, most infrastructure teams treated post-quantum cryptography as a long-term compliance item tied to 2030 or 2035 deadlines. The December 2026 `NSA press release <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>`_ and its accompanying guidance, *Immediate Actions to Push Toward Post-Quantum*, changed that timeline. Following responsible disclosures from frontier AI developers about discoveries affecting classical cryptography, the NSA, CISA and the Office of the National Cyber Director stated two things clearly. Existing encryption has not broken overnight, but waiting until the next decade is no longer reasonable for traffic that needs to stay confidential beyond the current hardware cycle.

Anyone operating a public network edge runs into the same practical risk. An attacker does not need a cryptographically relevant quantum computer or a new classical break today to expose tomorrow's data. Recording encrypted TLS traffic on a transit link is cheap and passive. If a connection relies only on classical elliptic-curve or RSA key exchange, any future break unlocks every session recorded before the upgrade. That harvest-now, decrypt-later window closes only when the TLS handshake itself uses post-quantum key establishment.

The advisory, together with the guidance gathered in the `NSA Post-Quantum Cryptography Resource Hub <https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/>`_, asks operators to act on five fronts: inventory cryptographic dependencies, move transport connections to TLS 1.3 with approved post-quantum key exchange, prepare certificate authorities and vendor acquisitions for the Commercial National Security Algorithm Suite 2.0 (`CNSA 2.0`_, governed for National Security Systems under CNSS Policy 15 with new acquisition milestones starting 1 January 2027), prioritize quantum-resistant firmware and hardware roots of trust, and isolate legacy systems that cannot be upgraded right away with compensating controls and active monitoring. The Resource Hub also stresses cryptographic agility, meaning systems should carry enough headroom and modularity to swap parameter sets as standards evolve rather than waiting for a single forklift upgrade. Before editing any configuration, it helps to separate what an edge load balancer and web application firewall can handle this week from what belongs to a longer procurement or PKI project.

.. typst-diagram:: art/nsa-action-map.typ
   :alt: Table mapping the five immediate actions from the December 2026 NSA post-quantum advisory against what Sibuna covers today and what remains a separate organizational workstream.
   :caption: Mapping the five immediate actions in the NSA advisory to what Sibuna delivers out of the box today and what requires separate engineering work.

Closing the recording window with hybrid TLS 1.3
------------------------------------------------

In TLS 1.3, Sibuna negotiates the hybrid group ``X25519MLKEM768`` (IANA code point ``0x11EC``), standardized in `RFC 10024`_. The mechanism pairs classical X25519 Diffie-Hellman with ML-KEM-768 from `NIST FIPS 203`_. Rather than trusting a new lattice scheme alone or leaving classical elliptic curves exposed on their own, both endpoints compute both shared secrets and concatenate them directly into the TLS 1.3 key schedule:

.. math::

   \mathrm{SS}_{\text{hybrid}} = \mathrm{SS}_{\text{ML-KEM-768}} \,\|\, \mathrm{SS}_{\text{X25519}} \in \{0, 1\}^{512}

Each half is 32 bytes. Because the 64-byte combined secret feeds HKDF-Extract, recovering the traffic keys requires breaking both ML-KEM-768 and X25519. On the wire, a client's hybrid key share carries a 1,184-byte ML-KEM-768 encapsulation key followed by a 32-byte X25519 public key, for :math:`1184 + 32 = 1216` bytes in total. Sibuna's reply carries a 1,088-byte ML-KEM-768 ciphertext followed by its 32-byte X25519 share, for :math:`1088 + 32 = 1120` bytes. Sibuna rejects any share of the wrong length or any encapsulation key that fails the FIPS 203 modulus check with an ``illegal_parameter`` alert.

.. figure:: art/hybrid-handshake-animated.svg
   :alt: Animated sequence showing a TLS 1.3 client sending a 1,216-byte X25519MLKEM768 share and a standalone X25519 share to Sibuna, Sibuna replying with a 1,120-byte share, and both deriving a 64-byte hybrid shared secret without breaking classical-only clients.

   One round trip establishes a 64-byte hybrid secret whenever both sides support ``X25519MLKEM768``. Classical clients and older origins fall back cleanly to ``X25519`` without a ``HelloRetryRequest``.

During an urgent rollout, the main operational concern is usually breaking older clients while protecting newer ones. Sibuna enables ``X25519MLKEM768`` by default through ``sibuna-tls`` on every TLS connection it manages, including public HTTPS listeners, HTTP/3 over QUIC, worker-level TLS, outbound origin pools, ACME traffic and console peer streams, without needing an extra feature flag. Current releases of Chrome, Edge, Firefox, Safari, OpenSSL 3.5 and Go 1.24 already offer ``X25519MLKEM768`` first, so modern browsers upgrade immediately. Older clients that do not list the hybrid group fall back to ``X25519`` or a NIST curve as before. When Sibuna connects as a client to an upstream backend, it sends both the hybrid share and a standalone ``X25519`` share in the first flight, so an origin that only speaks classical TLS finishes the handshake in one round trip with no extra retry.

Inside Sibuna itself, the admission tokens were already built on symmetric primitives rather than classical public-key exchange. Shield's session cookies and the gate's challenge records are authenticated with keyed BLAKE3, where Grover's algorithm offers at most a quadratic speedup, and the browser proof of sequential work relies on hash chains whose security holds in the quantum random oracle model. Adding hybrid key exchange closes the transport gap so cookies, headers and payloads stay confidential on the wire as well.

Teams often hold off on enabling post-quantum key exchange because of CPU overhead concerns. In Sibuna's pure-Rust ``ml-kem`` integration (`SID 0035 </sibuna/sid/records/0035-post-quantum-key-exchange.html>`_), measured on one thread of an AMD Ryzen 9 5950X with an ECDSA P-256 certificate, the server spends :math:`118\,\mu\mathrm{s}` per hybrid exchange compared to :math:`47\,\mu\mathrm{s}` for X25519 alone. That adds roughly :math:`71\,\mu\mathrm{s}` once per new TLS session, amortized across all HTTP/2 streams or HTTP/3 requests on that connection. On a wide-area link where round-trip latency is measured in tens of milliseconds, that extra server work is negligible.

.. typst-diagram:: art/pq-handshake-cost.typ
   :alt: Wire share size table and measured latency bars comparing X25519 and X25519MLKEM768 on one AMD Ryzen 9 5950X core from SID 0035.
   :caption: RFC 10024 wire sizes and measured handshake cost from SID 0035 on a single AMD Ryzen 9 5950X core.

Four deployments you can run today
----------------------------------

In practice, trying to rewrite twenty backend applications at once usually stalls a migration. A more workable starting point is to place Sibuna in front of the network paths that carry long-lived traffic first. The diagram below shows how a single Sibuna edge tier can handle public browsers, internal east-west RPC traffic and legacy systems at the same time.

.. graphviz::
   :alt: Deployment graph showing public browsers, internal clients and legacy devices connecting through Sibuna Edge to modern hybrid origins and isolated legacy applications.
   :caption: One Sibuna edge tier terminates hybrid TLS for public browsers and internal services while isolating legacy origins behind loopback or authenticated private links.

   digraph pq_deployments {
     graph [rankdir=LR, bgcolor="transparent", pad=0.1, nodesep=0.32, ranksep=0.45];
     node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=9.5,
       fontcolor="#20352f", color="#6a7c73", fillcolor="#fffffc", penwidth=0.7,
       margin="0.11,0.06", height=0.35];
     edge [fontname="Helvetica", fontsize=8, fontcolor="#55665e", color="#6a7c73",
       arrowsize=0.6, penwidth=0.7];

     browsers [label=<Browsers and APIs<BR/><FONT POINT-SIZE="8" COLOR="#55665e">HTTP/2 and HTTP/3</FONT>>,
       color="#3d5d70", fillcolor="#e8eff2"];
     internal [label=<Internal callers<BR/><FONT POINT-SIZE="8" COLOR="#55665e">Trust Sibuna local CA</FONT>>,
       color="#3d5d70", fillcolor="#e8eff2"];
     legacy_dev [label=<Older device<BR/><FONT POINT-SIZE="8" COLOR="#55665e">Loopback gateway</FONT>>,
       color="#8f5512", fillcolor="#fbf4e4"];

     subgraph cluster_sibuna {
       label=<Sibuna Edge>;
       fontname="Helvetica"; fontsize=9.5; fontcolor="#0c402c";
       style="dashed,rounded,filled"; color="#176a4b"; fillcolor="#f7f6f1";
       edge_tls [label=<TLS 1.3 Hybrid + WAF<BR/><FONT POINT-SIZE="8" COLOR="#0c402c">X25519MLKEM768, ACME, Local CA</FONT>>,
         color="#176a4b", fillcolor="#e7eee4", fontcolor="#0c402c"];
     }

     modern [label=<Modern origins<BR/><FONT POINT-SIZE="8" COLOR="#55665e">HTTP/1.1, HTTP/2, gRPC</FONT>>,
       color="#2b7a45", fillcolor="#e2f1e4"];
     legacy_app [label=<Legacy origins<BR/><FONT POINT-SIZE="8" COLOR="#55665e">Loopback or X25519 TLS</FONT>>,
       color="#8f5512", fillcolor="#fbf4e4"];

     browsers -> edge_tls [label="X25519MLKEM768", color="#176a4b", penwidth=1.1];
     internal -> edge_tls [label="X25519MLKEM768", color="#176a4b", penwidth=1.1];
     legacy_dev -> edge_tls [label="local HTTP", style=dashed, color="#8f5512"];
     edge_tls -> modern [label="hybrid TLS", color="#176a4b", penwidth=1.1];
     edge_tls -> legacy_app [label="isolated leg", style=dashed, color="#8f5512"];
   }

First, consider a public web application or API that currently terminates TLS on an older reverse proxy or directly inside an application server. You can bootstrap a checked Jlavi configuration in one command or write it explicitly. The configuration below terminates HTTPS and HTTP/3 with automatic ACME certificates, negotiates ``X25519MLKEM768`` with every supporting client, enables Shield inspection on public routes, forwards the portal on loopback and authenticates an upstream API pool over TLS:

.. code-block:: text

   fn edge() -> Map<Value> {
       return {
           global: {
               admin_socket: "/run/sibuna/edge.sock",
               acme: {
                   storage: "/var/lib/sibuna/certs",
                   directory: "letsencrypt-staging",
               },
           },
           http: { surface: "shield" },
           frontends: {
               https: {
                   binds: ["0.0.0.0:443"],
                   tls: {
                       auto: ["portal.example.org", "api.example.org"],
                       http3: true,
                   },
                   default_backend: "portal",
                   routes: [{
                       host: "api.example.org",
                       path_prefix: "/v1/",
                       backend: "api",
                   }],
               },
           },
           backends: {
               portal: { servers: ["127.0.0.1:8080"] },
               api: {
                   http_version: "1.1",
                   tls: {
                       ca_file: "/etc/sibuna/origin-ca.pem",
                       sni: "api.internal",
                   },
                   servers: ["10.20.1.10:8443", "10.20.1.11:8443"],
               },
           },
       }
   }

Test issuance against ``letsencrypt-staging`` first, then switch ``directory`` to ``"letsencrypt"`` for production. If you already manage PEM bundles externally, replace ``auto`` with ``crt: "/etc/sibuna/certs/portal.pem"``. Note also that Sibuna's ACME client supports RFC 9773 renewal information, fallback certificate authorities and external account binding, which builds the certificate agility the NSA asks for well before public authorities begin issuing post-quantum certificates.

Second, internal east-west traffic is often left unencrypted or pinned to long-lived static certificates because standing up an internal PKI feels heavy. In Sibuna, listing a private name such as ``orders.internal`` under ``tls.auto`` instructs the local authority to issue and renew short-lived certificates automatically, complete with a revocation list. Internal HTTP/2 and gRPC callers trust Sibuna's local root certificate and negotiate ``X25519MLKEM768`` on every connection:

.. code-block:: text

   fn edge() -> Map<Value> {
       return {
           global: {
               admin_socket: "/run/sibuna/edge.sock",
               acme: { storage: "/var/lib/sibuna/certs" },
           },
           frontends: {
               internal: {
                   binds: ["10.20.0.5:443"],
                   tls: {
                       auto: ["orders.internal", "billing.internal"],
                       http3: true,
                   },
                   default_backend: "orders",
                   routes: [{
                       host: "billing.internal",
                       backend: "billing",
                       firewall: false,
                   }],
               },
           },
           backends: {
               orders: {
                   http_version: "2",
                   servers: ["10.20.2.10:50051"],
               },
               billing: {
                   http_version: "1.1",
                   servers: ["10.20.2.20:8080"],
               },
           },
       }
   }

Export the local root once with ``sibuna ctl /run/sibuna/edge.sock show ca > sibuna-root.crt`` and install it only on machines you control, protecting the storage directory like a private key.

Third, the NSA advisory explicitly calls out systems that cannot be upgraded immediately, such as older appliances, industrial controllers and embedded services. Our earlier note on `older devices and RSA <legacy-devices-and-rsa.html>`_ walks through this case in detail. Placing Sibuna directly in front of the legacy service lets public browsers negotiate hybrid TLS with Sibuna while the short backend leg stays on loopback or an authenticated classical TLS connection verified with ``ca_file`` and ``sni``. When an older device initiates outbound requests instead, running Sibuna beside it as a local gateway upgrades the network leg to ``X25519MLKEM768`` without touching device firmware. At the same time, Sibuna supplies the compensating controls the advisory asks for around un-upgradable assets: per-client flow limits, rate limits, Shield HTTP inspection, browser challenges and DDoS admission controls under attack.

Fourth, once a single host passes verification, you can roll the configuration across an edge fleet without dropping live work. Every change runs through ``sibuna check -f edge.jlv`` before touching a listener. A reload applies new routes to new connections while established TCP streams keep their backend, and on Linux a binary upgrade transfers listening sockets cleanly. For multi-node deployments, Sibuna's database authority (``sibuna authority diff`` and ``sibuna authority apply``) lets a team publish one reviewed Jlavi configuration across every edge node with revision checks and clean rollback.

Verifying every hop and recording evidence
------------------------------------------

Tracking a migration in a spreadsheet is not enough on its own; we want a reproducible check that records the certificate identity, TLS version and negotiated group on each listener. With OpenSSL 3.5 or later, restricting ``s_client`` to ``X25519MLKEM768`` makes the probe fail immediately if anything along the path strips the group or falls back silently:

.. code-block:: sh

   sibuna check -f edge.jlv

   printf '%s\r\n' 'GET /status HTTP/1.1' \
     'Host: portal.example.org' 'Connection: close' '' |
     openssl s_client -connect 127.0.0.1:443 \
       -servername portal.example.org \
       -verify_hostname portal.example.org \
       -CAfile ca.pem -verify_return_error \
       -tls1_3 -groups X25519MLKEM768 \
       -alpn http/1.1 -brief -ign_eof

   sibuna ctl /run/sibuna/edge.sock show certs
   sibuna ctl /run/sibuna/edge.sock show servers

When ``curl`` is linked against OpenSSL 3.5 or later, ``curl -v https://portal.example.org/status`` prints ``TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768`` directly in the handshake trace. Remember one subtle point when verifying a backend pool: probing the origin from your laptop tells you what your laptop negotiated, not what Sibuna negotiated. To document the backend hop, inspect the negotiated group on the origin server itself while traffic flows through Sibuna. Record the test date, public hostname, certificate issuer from ``show certs``, negotiated frontend and backend groups, and any short loopback segment in your cryptographic inventory.

Where Sibuna stops, and what still needs its own plan
-----------------------------------------------------

It is also important to be clear about what Sibuna does not cover today. Putting Sibuna at the edge closes the harvest-now, decrypt-later transport gap right away, but it does not complete a full CNSA 2.0 transition by itself.

First, distinguish between open-web post-quantum transport and the stricter National Security System parameter set published in the `NSA Post-Quantum Cryptography Resource Hub <https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/>`_. CNSA 2.0 specifies ``ML-KEM-1024`` for key establishment, ``ML-DSA-87`` for general digital signatures, stateful hash-based ``LMS`` or ``XMSS`` for firmware and software code signing, and ``AES-256`` with ``SHA-384`` or ``SHA-512`` for symmetric protection. On the symmetric side, Sibuna already negotiates ``TLS_AES_256_GCM_SHA384`` in TLS 1.3. On the key-exchange side, Sibuna ships ``X25519MLKEM768`` because that is the standardized hybrid group offered by every major web browser, OpenSSL 3.5 and Go 1.24 today. Because ``sibuna-tls`` wires key exchange through a modular ``Hybrid`` combinator over the pure-Rust ``ml-kem`` crate, adding ``ML-KEM-1024`` or NIST-curve hybrid groups later is an additive provider change rather than an application rewrite, which fits the cryptographic agility principle in the NSA guidance.

Second, certificate signatures remain ECDSA or RSA today. Public browsers and public certificate authorities do not yet issue or trust ``ML-DSA-87`` certificates on the open web. Unlike key exchange, a signature protects authentication only during the live handshake and cannot be retroactively broken to decrypt recorded traffic, which is why transport key exchange comes first and certificate signatures follow as CAs and browsers ship ML-DSA support.

Several other items sit outside Sibuna's current scope and need their own entries in your transition plan. Sibuna does not hold FIPS 140 cryptographic module validation; deployments governed by CNSS Policy 15 or federal procurement rules starting in January 2027 must verify module validation requirements separately. When Sibuna connects to a shared PostgreSQL cluster database, ``sqlx`` builds that TLS session with ``ring``'s default provider, so the database link stays classical and should run on a private or encrypted network tier. Hardware roots of trust, TPM attestation and stateful ``LMS`` or ``XMSS`` device firmware signing belong to the hardware vendor and boot chain, not an edge proxy. Finally, Sibuna currently keeps classical ``X25519`` fallback enabled so older clients continue to work, and access logs record the TLS version and cipher suite rather than the negotiated key-exchange group (tracked as open questions in SID 0035).

Within those boundaries, moving exposed network paths to ``X25519MLKEM768`` today removes the largest retroactive decryption risk most teams face, buys practical time for legacy applications and hardware refresh cycles, and avoids rewriting the services behind the proxy. For step-by-step loopback test files, regional timelines and complete Jlavi reference options, continue with the `post-quantum migration guide <../book/post-quantum-transport.html>`_, the `Jlavi configuration guide <../book/jlavi.html>`_ and the `operations guide <../book/operations.html>`_.

References
----------

1. National Security Agency (NSA). *NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems*, press release announcing *Immediate Actions to Push Toward Post-Quantum* with CISA and ONCD, 2 December 2026. `NSA Press Release <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>`_
2. National Security Agency (NSA). *Post-Quantum Cryptography Resource Hub* (CNSA 2.0 guidance, CNSS Policy 15 milestones and cryptographic agility resources). `NSA PQC Resource Hub <https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/>`_
3. National Security Agency (NSA). *Announcing the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)*, Cybersecurity Advisory, September 2022. `CNSA 2.0 Advisory PDF <https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF>`_
4. Kwiatkowski, K., Kampanakis, P., Westerbaan, B. E. and Stebila, D. *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, IETF `RFC 10024 <https://www.rfc-editor.org/rfc/rfc10024.html>`_, August 2026 (defines ``X25519MLKEM768``, code point ``0x11EC``).
5. National Institute of Standards and Technology (NIST). *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, `NIST FIPS 203 <https://csrc.nist.gov/pubs/fips/203/final>`_, August 2024.
6. Gable, A. *ACME Renewal Information (ARI) Extension*, IETF `RFC 9773 <https://www.rfc-editor.org/rfc/rfc9773.html>`_, June 2025.
7. Vikrant Rathore. *Post-Quantum Key Exchange*, Sibuna Improvement Design `SID 0035 </sibuna/sid/records/0035-post-quantum-key-exchange.html>`_, 26 November 2026 (``sibuna-tls`` hybrid ``X25519MLKEM768`` design, AMD Ryzen 9 5950X benchmarks and open questions).
8. Sibuna Contributors. *Mathematical Foundations of Sibuna: Sequential Work, Symmetric Authentication, Bounded State, and Linear-Time Inspection*, Sibuna Improvement Design `SID 0006 </sibuna/sid/records/0006-mathematical-foundations.html>`_, updated 15 October 2026 (keyed BLAKE3 authentication and post-quantum proof of sequential work).
9. Vikrant Rathore. *If RSA breaks, what happens to an older device?*, `Sibuna Writings <legacy-devices-and-rsa.html>`_, 26 November 2026.
10. Sibuna Documentation. `Post-Quantum Migration Guide <../book/post-quantum-transport.html>`_, `Jlavi Configuration Guide <../book/jlavi.html>`_ and `Operations Guide <../book/operations.html>`_.

.. _CNSA 2.0: https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
.. _RFC 10024: https://www.rfc-editor.org/rfc/rfc10024.html
.. _NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
