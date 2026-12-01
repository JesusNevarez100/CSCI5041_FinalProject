# Presentation outline and rehearsal notes

Target: **34 minutes 30 seconds of prepared content**, followed by questions.

The supplied project-guideline.pdf says 20–25 minutes; the team’s newer instruction is a minimum of 30 minutes. This outline follows the newer instruction. Confirm the allotted upper limit if necessary.

This is a content/rehearsal outline, not a finished slide deck. Timings are targets, not measured speaking durations. Rehearse before claiming the minimum is satisfied.

Presenters: Jesus (slides 1–12, 18 minutes); Daniel (slides 13–22, 15 minutes); both (slides 23–24, 1 minute 30 seconds). Adjust the split together if desired.

## Timing and ownership

| Slide | Topic | Presenter | Duration | Elapsed end |
| --- | --- | --- | --- | --- |
| 1 | Email-Based Identity-Based Encryption | Jesus | 0:45 | 0:45 |
| 2 | Research question and presentation roadmap | Jesus | 1:15 | 2:00 |
| 3 | Certificate-based recipient enrollment | Jesus | 1:30 | 3:30 |
| 4 | Identity-based encryption and the PKG | Jesus | 1:30 | 5:00 |
| 5 | The pairing relationship behind Boneh–Franklin | Jesus | 1:30 | 6:30 |
| 6 | Why hybrid encryption | Jesus | 1:30 | 8:00 |
| 7 | Email identity encoding | Jesus | 1:30 | 9:30 |
| 8 | Binary-safe session-key encoding | Jesus | 1:30 | 11:00 |
| 9 | Authenticated envelopes and JSON files | Jesus | 1:30 | 12:30 |
| 10 | Local-CA baseline implementation | Jesus | 1:30 | 14:00 |
| 11 | Simulated authorization and its boundary | Jesus | 1:30 | 15:30 |
| 12 | Demonstration: encrypt before enrollment | Jesus | 2:30 | 18:00 |
| 13 | Threat model and test coverage | Daniel | 1:30 | 19:30 |
| 14 | Replay, key compromise and certificate expiration | Daniel | 1:30 | 21:00 |
| 15 | Authority compromise: PKG versus CA | Daniel | 2:00 | 23:00 |
| 16 | Confirmed weakness: insufficient IBE masking | Daniel | 1:30 | 24:30 |
| 17 | What the security findings establish | Daniel | 1:30 | 26:00 |
| 18 | Benchmark methodology | Daniel | 1:30 | 27:30 |
| 19 | Authority setup and recipient enrollment | Daniel | 1:30 | 29:00 |
| 20 | Encryption and decryption latency | Daniel | 1:30 | 30:30 |
| 21 | Ciphertext size and serialization overhead | Daniel | 1:15 | 31:45 |
| 22 | Credential storage and distribution model | Daniel | 1:15 | 33:00 |
| 23 | Tradeoffs and next steps | Jesus + Daniel | 1:00 | 34:00 |
| 24 | Conclusion and questions | Jesus + Daniel | 0:30 | 34:30 |

## Slide content and speaking cues

On-slide copy below is the content budget, not a script to place entirely on each slide. Speaker notes explain what to say. Keep evidence and limitations together.

### 1. Email-Based Identity-Based Encryption

**Presenter:** Jesus · **Target:** 0:45

**On slide:** Email identities, hybrid encryption, and a certificate-based baseline; Jesus Nevarez and Daniel (confirm preferred full name).

**Speaker notes:** Introduce the team and research question. Say that we implemented two working prototypes and evaluated both performance and security. Preview the central tension: simpler enrollment comes with authority trust, and a functioning implementation can still leak information. Do not claim this is a production email service.

**Visual:** Minimal title and names.

**Evidence:** README.md

### 2. Research question and presentation roadmap

**Presenter:** Jesus · **Target:** 1:15

**On slide:** Can a sender encrypt to an email address before the recipient enrolls? Background → implementation → demonstration → security → measured results.

**Speaker notes:** Use Alice sending to Bob as the running example. Alice knows Bob’s email, but Bob has not obtained a decryption key. Explain what we will evaluate: confidentiality assumptions, authority trust, operation latency and storage. State that the certificate comparison was required and both workflows encrypt the same message bytes with AES-GCM.

**Visual:** One running sender/recipient example with the roadmap below.

**Evidence:** IBE_PROJECT_PLAN.md; deliverables/summary.md

### 3. Certificate-based recipient enrollment

**Presenter:** Jesus · **Target:** 1:30

**On slide:** Recipient generates a key pair. CA signs the email/public-key binding. Sender obtains and validates the certificate before encryption.

**Speaker notes:** Explain that the email itself is not the RSA public key. The certificate binds that address to a key under a trusted CA signature. Trusting an arbitrary self-signed certificate from a message would defeat the model. Our root is pinned locally; certificate discovery and network costs are excluded. Walk through why enrollment precedes encryption in our baseline.

**Visual:** Editable sequence: recipient → CA → certificate → sender.

**Evidence:** ibe_project/certificate_baseline.py; CERTIFICATE_BASELINE.md

### 4. Identity-based encryption and the PKG

**Presenter:** Jesus · **Target:** 1:30

**On slide:** Public parameters + recipient identity permit encryption. PKG master secret derives recipient private keys. Extraction may happen after encryption.

**Speaker notes:** Contrast the recipient-specific certificate with one authenticated system configuration shared by senders. Bob’s email is a public identifier, not a password. The private key is not derived from the email alone: the PKG master secret is necessary. Explain that public parameters still require authentic distribution. This moves trust rather than eliminating it.

**Visual:** Editable workflow with separate public-parameter and private-key paths.

**Evidence:** ibe_project/hybrid.py; deliverables/documentation/THREAT_MODEL.md

### 5. The pairing relationship behind Boneh–Franklin

**Presenter:** Jesus · **Target:** 1:30

**On slide:** Q_ID = H1(ID); P_pub = sP; d_ID = sQ_ID. Sender and recipient obtain matching pairing values: e(Q_ID, P_pub)^r = e(d_ID, rP).

**Speaker notes:** Define s as the master scalar, P as a public group element, r as sender randomness and d_ID as the recipient key. Explain G1/G2 as input groups and GT as the pairing output. The equality follows from bilinearity and lets different inputs reach the same shared value. These equations explain the pairing core; Charm also uses sigma, hash-derived r and a consistency check. Do not present this equality alone as the complete encryption algorithm or a security proof.

**Visual:** Large equality with color-matched public/secret inputs; no code dump.

**Evidence:** Charm ibenc_bf01.py in installed dependency; experiments/check_masking.py

### 6. Why hybrid encryption

**Presenter:** Jesus · **Target:** 1:30

**On slide:** IBE or RSA protects a fresh 32-byte session key. AES-256-GCM encrypts the payload with a fresh 12-byte nonce and a 16-byte tag.

**Speaker notes:** Explain why we do not encrypt a one-mebibyte payload directly with RSA or the IBE message encoder. AES handles the payload while asymmetric encryption handles the small key. A fresh key and nonce are generated for every encryption. GCM detects changes but does not authenticate the human sender. Both schemes share this payload design to make the comparison interpretable.

**Visual:** Two-layer diagram: key transport above payload encryption.

**Evidence:** ibe_project/hybrid.py; ibe_project/certificate_baseline.py

### 7. Email identity encoding

**Presenter:** Jesus · **Target:** 1:30

**On slide:** Strip surrounding whitespace; lowercase domain; preserve local-part case, dots and tags. Prefix IBE identities with csci4041:email-ibe:v1:.

**Speaker notes:** Work through Alice+tag@EXAMPLE.COM becoming Alice+tag@example.com and then receiving the IBE prefix. Explain that inconsistent encoding causes the PKG and sender to target different identities. We deliberately support a restricted ASCII format; this is not a full email standards parser. Distinguish identity formatting from proof of mailbox access. Charm performs the scheme-specific group hash.

**Visual:** One exact before/after example and a formatting-versus-authorization distinction.

**Evidence:** ibe_project/identity.py; tests/test_email_verification.py

### 8. Binary-safe session-key encoding

**Presenter:** Jesus · **Target:** 1:30

**On slide:** Encoded key = 0x01 || 32-byte AES key. Explicit big-endian conversion preserves zero bytes. Require exact length and prefix after decryption.

**Speaker notes:** Describe the observed conversion problems: leading zeros disappeared, and the original conversion path also truncated embedded NUL bytes. The prefix preserves the leading length information; the adapter avoids NUL-sensitive byte conversion. All-zero and random key tests verify exact round trips. Stress that this fixes representation only. It does not fix the short-mask vulnerability Daniel will explain.

**Visual:** 33-byte layout with a one-byte prefix and 32-byte key.

**Evidence:** ibe_project/key_encoding.py; ibe_project/boneh_franklin.py; examples/ibe_smoke_test.py

### 9. Authenticated envelopes and JSON files

**Presenter:** Jesus · **Target:** 1:30

**On slide:** Envelope: version, identity, wrapped key, nonce and ciphertext/tag. Associated data binds metadata. JSON represents binary fields with Base64 or hexadecimal.

**Speaker notes:** Explain that serialization packages already encrypted data; it adds no secrecy. Show which fields are visible and why metadata changes must be rejected. Baseline metadata includes the certificate fingerprint, which identifies but does not validate the certificate. JSON parsing checks structure; successful parsing is not authenticated decryption. Envelopes are portable representations, but key persistence and cross-host interoperability are not demonstrated.

**Visual:** Annotated envelope fields, no private key or master secret.

**Evidence:** ibe_project/serialization.py; ibe_project/certificate_serialization.py

### 10. Local-CA baseline implementation

**Presenter:** Jesus · **Target:** 1:30

**On slide:** RSA-2048 recipient keys; directly signed X.509 email certificate; pinned root; OAEP-SHA256 session-key wrapping; AES-GCM payload encryption.

**Speaker notes:** Name the validation checks: root/leaf signatures, validity, email SAN, non-CA leaf, key encipherment, email-protection purpose and supported critical extensions. This is one root with direct leaves, not general path building. Expiry blocks new normal encryption, not decryption of old messages. Explain that the recipient private key never needs to be provided to the CA. Issuance is a trusted internal operation in the demo.

**Visual:** Certificate validation checklist beside RSA/AES workflow.

**Evidence:** CERTIFICATE_BASELINE.md; ibe_project/certificate_baseline.py

### 11. Simulated authorization and its boundary

**Presenter:** Jesus · **Target:** 1:30

**On slide:** VerifiedPKG requires a one-time code before key issuance. Ten-minute expiry; five attempts; single use. Email delivery is simulated.

**Speaker notes:** Explain request/challenge/response: the challenge stores the identity, and successful verification cannot select a different recipient. The fake inbox intentionally reveals the code for demonstration. SMTP delivery is implemented but not live-verified. Direct issue_key is internal and bypasses this wrapper. This demonstrates access control flow, not real mailbox ownership, MFA or a deployed secure key-delivery service.

**Visual:** Challenge sequence with a clearly labeled simulated inbox.

**Evidence:** ibe_project/email_verification.py; EMAIL_VERIFICATION.md

### 12. Demonstration: encrypt before enrollment

**Presenter:** Jesus · **Target:** 2:30

**On slide:** Create ciphertext → request simulated authorization → reject wrong code → accept correct code → issue key → decrypt → reject code reuse.

**Speaker notes:** Use the prepared simulated_authorization_demo command. Pause at each outcome to explain what it establishes. Run the baseline demo afterward if rehearsed within the slot. Show one saved JSON envelope or a prepared screenshot rather than opening every file. Do not run benchmarks or configure SMTP live. Close with the distinction that functional success is not proof of cryptographic security. Handoff: “Daniel will now explain what our security experiments and measurements tell us about these workflows.”

**Visual:** Terminal demonstration; backup screenshots/recording ready.

**Evidence:** examples/simulated_authorization_demo.py; examples/certificate_baseline_demo.py

### 13. Threat model and test coverage

**Presenter:** Daniel · **Target:** 1:30

**On slide:** Observer, tampering, unauthorized issuance, recipient-key compromise and authority compromise. 30 implementation tests + 9 evaluation tests = 39 passing tests.

**Speaker notes:** Explain attacker capabilities without claiming the tests cover all attacks. Local compromise tests grant the attacker a secret; they do not demonstrate how compromise occurs. Passing replay tests confirms a missing protection, not replay resistance. Separate functional checks from architectural experiments and upstream implementation investigations. Explain independent reproduction on x86_64.

**Visual:** Threat/experiment/outcome table with three representative rows.

**Evidence:** deliverables/documentation/THREAT_MODEL.md; deliverables/documentation/TEST_MATRIX.md; tests/test_security_evaluation.py

### 14. Replay, key compromise and certificate expiration

**Presenter:** Daniel · **Target:** 1:30

**On slide:** Unchanged ciphertext can be replayed. Recipient-key compromise exposes retained messages. Expired certificates block new encryption but do not erase old decryption capability.

**Speaker notes:** Explain why random session keys alone do not provide forward secrecy: old session keys remain recoverable from old envelopes using the long-term recipient key. No replay database exists. Certificate validity is a check at encryption time, not a mechanism that destroys private keys or ciphertext. These are model limitations supported by experiments, not failures of AES-GCM authentication.

**Visual:** Three experiments with explicit observed results.

**Evidence:** tests/test_security_evaluation.py; deliverables/security_findings.md

### 15. Authority compromise: PKG versus CA

**Presenter:** Daniel · **Target:** 2:00

**On slide:** PKG master secret derives recipient keys and decrypts historical IBE messages. CA signing-key compromise enables fraudulent bindings but does not directly decrypt historical genuine RSA envelopes.

**Speaker notes:** Walk through the two compromise tests. For IBE, extract a key after obtaining the master secret and decrypt a pre-existing envelope. For RSA, an attacker certificate can redirect future encryption to an attacker key; that attacker key and CA key cannot decrypt ciphertext wrapped to the genuine old recipient key. Do not claim CA compromise is harmless or that RSA provides forward secrecy. Discuss key escrow as an architectural property separate from the mask implementation bug.

**Visual:** Side-by-side historical/future-message consequences.

**Evidence:** tests/test_security_evaluation.py; deliverables/security_findings.md

### 16. Confirmed weakness: insufficient IBE masking

**Presenter:** Daniel · **Target:** 1:30

**On slide:** The mask is bounded by the roughly 224-bit scalar field. The encoded AES-key integer is 257 bits. High-order bits remain unchanged under XOR.

**Speaker notes:** Show W = encoded_key XOR mask. A mask has zeros above its highest bit; XOR with zero preserves the corresponding message bits. The fixed prefix is public, but at least the first 32 AES-key bits are also exposed. We reproduced this directly on ciphertexts. This affects the tested implementation/configuration, not a general claim that Boneh–Franklin is inherently broken. It remains unresolved in the benchmarked code.

**Visual:** Bit alignment: prefix | exposed key bits | masked lower bits.

**Evidence:** experiments/check_masking.py; results/masking.txt; deliverables/security_findings.md

### 17. What the security findings establish

**Presenter:** Daniel · **Target:** 1:30

**On slide:** Partial AES-key exposure confirmed; full recovery not demonstrated. G2 membership predicate fails on valid generated points; exploitability not established. Functional tests do not prove security.

**Speaker notes:** Explain that bit exposure violates the intended hiding of the full session key without demonstrating practical recovery of the remaining key bits. G2 failures reproduce on ARM64 and x86_64, but the root cause is not established. The parser cannot claim full subgroup validation. Avoid reducing security to a simple 256-minus-32 bit claim: the whole construction needs analysis. A correction would require reviewed scheme-consistent masking, regression tests and new benchmarks.

**Visual:** Two columns: observed evidence and claims not established.

**Evidence:** experiments/check_group_membership.py; results/group_membership.txt; deliverables/security_findings.md

### 18. Benchmark methodology

**Presenter:** Daniel · **Target:** 1:30

**On slide:** Same x86_64 host; five payload sizes; five warmups; 100 standard trials; 20 expensive-operation trials. 2,860 timing samples across 31 groups.

**Speaker notes:** Name the i7-9750H, Python 3.11.15, Charm 0.62 and cryptography 50.0.2 environment. Timing uses perf_counter_ns; correctness checks are outside the interval. Medians and IQR summarize variability. Normal RSA encryption includes certificate validation; prevalidated encryption is measured separately. Email/network/human delays are excluded. These are non-equivalent-security prototype comparisons. The environment record includes low-power mode; retain this when discussing host-specific results.

**Visual:** Method table with excluded costs and sample counts.

**Evidence:** deliverables/environment.json; deliverables/documentation/BENCHMARK_METHODOLOGY.md; benchmarks/benchmark.py

### 19. Authority setup and recipient enrollment

**Presenter:** Daniel · **Target:** 1:30

**On slide:** Median setup: IBE 28.105 ms; CA 31.244 ms. IBE issuance 1.185 ms; RSA recipient generation 29.254 ms plus certificate issuance 0.620 ms.

**Speaker notes:** Use the setup/enrollment chart. Explain that RSA generation and IBE extraction perform different work under different authority models. The 24.7× comparison is extraction versus RSA key generation alone, not complete human enrollment. Do not add medians and call the sum a measured enrollment median. Point out RSA generation variability and that authorities are not recreated for each message.

**Visual:** Use ibe_presentation_graphs/setup_enrollment.png as the evidence reference; recreate editable chart later if building slides.

**Evidence:** results/timing_summary.csv; deliverables/timings.csv

### 20. Encryption and decryption latency

**Presenter:** Daniel · **Target:** 1:30

**On slide:** IBE encryption 24.81–26.26 ms; RSA with validation 0.196–0.454 ms. IBE decryption 21.69–22.97 ms; RSA 0.536–0.789 ms.

**Speaker notes:** Use encryption/decryption figures and identify units and payload sizes before interpreting them. Across these tests RSA was roughly 55–127× faster for encryption and 28–43× for decryption. IBE cost changes little because pairing work dominates; this is an interpretation, not an isolated profiling result. Explain the separate 0.117 ms certificate validation median. Keep the security-equivalence caveat visible.

**Visual:** Encryption and decryption charts with common legend and legible scale.

**Evidence:** ibe_presentation_graphs/encryption_latency.png; ibe_presentation_graphs/decryption_latency.png; results/timing_summary.csv

### 21. Ciphertext size and serialization overhead

**Presenter:** Daniel · **Target:** 1:15

**On slide:** Empty-message JSON: IBE 734 B; RSA 633 B. 1 MiB payload: IBE 1,398,834 B; RSA 1,398,733 B. Median difference: 101 B.

**Speaker notes:** Explain the difference between raw crypto components and total JSON file size. Base64 dominates the approximately 33.4% overhead at one MiB, so similar expansion does not mean identical algorithms. Sizes exclude separate certificate/root and public-parameter distribution. State 200 observations across ten size groups and that these are medians, not a guarantee of every random envelope length.

**Visual:** Ciphertext/overhead chart; emphasize JSON units.

**Evidence:** deliverables/sizes.csv; results/size_summary.csv; ibe_presentation_graphs/ciphertext_overhead.png

### 22. Credential storage and distribution model

**Presenter:** Daniel · **Target:** 1:15

**On slide:** Median IBE public parameters 568 B; CA certificate 762 B; recipient certificate 798 B. Illustrative cached distribution: IBE 568 B; RSA 762 + 798n B.

**Speaker notes:** Explain that the projection assumes one authority, identities already known and cached material for n distinct recipients. It is not measured network traffic or a multi-recipient encryption benchmark. Recipient private-key medians were 248 B for IBE and 1,217 B for RSA under different formats. Do not imply equal security or omit the need to authenticate public parameters. This illustrates the architectural convenience that motivates IBE despite slower message operations.

**Visual:** Credential chart plus clearly labeled mathematical projection.

**Evidence:** results/credentials.csv; results/credential_summary.csv; ibe_presentation_graphs/credential_distribution_projection.png

### 23. Tradeoffs and next steps

**Presenter:** Jesus + Daniel · **Target:** 1:00

**On slide:** IBE: deferred enrollment and no per-recipient certificate lookup. Costs: PKG escrow, measured latency and unresolved implementation weakness. Baseline: faster measured message operations; recipient enrollment/certificate required.

**Speaker notes:** Jesus summarizes what was built and the enrollment difference in 30 seconds. Daniel summarizes measured outcomes and limitations in 30 seconds. Future work: review/correct the IBE construction, resolve point validation, persist keys securely, test cross-host interoperability and integrate real mailbox verification. Rebenchmark any corrected implementation separately; do not mix repaired timings with current results.

**Visual:** Compact comparison table with limitations retained.

**Evidence:** deliverables/summary.md; README.md

### 24. Conclusion and questions

**Presenter:** Jesus + Daniel · **Target:** 0:30

**On slide:** Email identities simplify recipient key distribution. Trust and implementation correctness remain essential. Working round trips do not establish confidentiality.

**Speaker notes:** Give the concluding answer to the research question before opening questions. The prototype demonstrates feasibility and exposes the costs and a concrete implementation weakness. State the division of contributions: Jesus implemented both workflows; Daniel reproduced, evaluated and benchmarked them. Then invite questions. Do not depend on audience questions to reach 30 minutes.

**Visual:** Three concise takeaways; questions prompt.

**Evidence:** deliverables/summary.md

## Demo runbook: slide 12

Before class, activate the environment in the repository root and increase terminal font size. Open a second terminal with the baseline command ready. Never run SMTP setup or a full benchmark live.

```sh
source .venv/bin/activate
python -m examples.simulated_authorization_demo
```

1. Accept alice@example.com or another example identity. Point out that ciphertext already exists before key issuance.
2. Show the clearly labeled simulated inbox. Enter `invalid` once; explain that key issuance was denied.
3. Enter the displayed eight-digit code. Explain issuance, message recovery and automatic code-reuse rejection.
4. If within the rehearsed 2:30 slot, run the baseline demo:

```sh
python -m examples.certificate_baseline_demo
```

5. Explain recipient key generation and certificate validation before encryption. Point out wrong-email and tampering rejection.
6. Show a prepared JSON screenshot only if time permits. Explain that it contains encrypted data and metadata, not private keys.

**Fallback:** Prepare screenshots or a recording of steps 1–5 before class. If a command fails, switch promptly and narrate the same steps for the allotted time. No backup recording has been created by this outline. A prerecorded demonstration still needs live explanation; do not skip the slot and assume Q&A will restore the minimum.

## Rehearsal plan

- First pass: each presenter explains their slides without reading every word. Mark actual elapsed times.
- Second pass: rehearse together, including terminal switching and the handoff at 18:00.
- Target 33–35 minutes in an uninterrupted run; reserve questions afterward. Speak naturally rather than slowing down artificially.
- If under 30 minutes, deepen slides 5, 15–18 with the pairing equality, compromise scenarios, mask diagram and measurement boundaries.
- If over the permitted upper limit, shorten repeated definitions and use the fallback demo narration; retain the security caveats.
- At 18:00 Jesus should hand off to Daniel; at 31:45 Daniel should be on credential storage/distribution; conclusions start at 33:00.
- Confirm names on the cover and who answers implementation versus evaluation questions.

## Questions to prepare for

| Likely question | Answer to practice |
| --- | --- |
| Does the email address become the secret key? | No. It is public identity input; the PKG master secret derives the private key. |
| Does IBE eliminate trust or all certificates? | No. Public parameters still require authenticated distribution; recipient-specific certificates are avoided. |
| Why not encrypt the payload directly with IBE/RSA? | The prototype uses asymmetric key transport plus efficient authenticated symmetric encryption for arbitrary payloads. |
| Why does the prefix fix leading zeros? | A nonzero first byte preserves the integer’s leading length; explicit conversion also avoids embedded-NUL truncation. It does not fix masking. |
| Does the prefix cause the whole leak? | No. The short mask leaves high bits unchanged; even the original 256-bit key exceeds the roughly 224-bit mask. The prefix adds a known high byte. |
| Does exposing 32 key bits mean AES is broken or full recovery occurred? | No. It is a key-hiding weakness in the tested IBE wrapping implementation; full key recovery and an overall security level were not established. |
| Can the CA decrypt old messages? | Not using only its signing key in this design. It can issue fraudulent certificates affecting future encryption. |
| Do random AES session keys provide forward secrecy here? | No. Long-term decryption keys can recover old wrapped session keys from recorded envelopes. |
| Is simulated email verification real authentication? | It demonstrates the authorization gate only. Real mailbox control and remote key delivery were not demonstrated. |
| Were the comparisons fair? | Same host/payloads and shared AES-GCM; operation boundaries are explicit. Security strengths, algorithms and serialized credential formats differ. |
| Is RSA always faster than IBE? | No universal claim. These prototype versions/configurations showed the reported timings on the recorded host. |
| Have ARM64 and x86_64 exchanged encrypted files? | No. Local reproduction on each host is different from exchanging common keys/parameters across hosts. |
| What would you fix first? | Review the IBE scheme-consistent masking and point validation, then rerun security checks and benchmarks on a separately identified revision. |

## Backup slides (not included in the 34:30 timing)

- Reference list: Charm source, Boneh–Franklin paper, cryptography documentation and project evidence files.
- Envelope field example and exact byte accounting.
- Full benchmark table with median/IQR and operation definitions.
- Authorization-state transitions, expiry and attempt-limit tests.
- Raw masking experiment output and group-membership reproduction.

## Source and claim checklist

- Link numerical results to results/timing_summary.csv, results/size_summary.csv and results/credential_summary.csv; retain raw data links.
- Use deliverables/environment.json for host/software/power settings; do not present ARM64 smoke-run timings as Daniel’s x86_64 measurements.
- Sources for architecture and limits: implementation files, CERTIFICATE_BASELINE.md, EMAIL_VERIFICATION.md and deliverables/security_findings.md.
- Cite the Boneh–Franklin paper and exact Charm implementation when building the background/math slides. Paper link recorded in Charm source: https://crypto.stanford.edu/~dabo/papers/bfibe.pdf .
- Do not claim the masking issue was fixed, that security strengths match, that G2 exploitability was proved, or that real mailbox ownership was verified.
- Display material caveats on the relevant results slides, not only in backup notes.
- Confirm all supplied graph legends/scales/units against CSVs when assembling the actual deck; editable charts can be recreated from raw data.
- The guidelines also require a separate technical report; this outline does not replace it.
