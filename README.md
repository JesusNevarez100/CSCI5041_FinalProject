# Email-Based Identity-Based Encryption

A Python course research prototype comparing email-based Boneh–Franklin
identity-based encryption (IBE) with a local-CA certificate-based RSA hybrid
encryption baseline. Both workflows use AES-256-GCM for message encryption.
The final presentation is due December 1, 2026.

## Project status and security limitations

Both encryption workflows, JSON envelope serialization, simulated authorization,
security experiments and performance benchmarks are implemented. Evaluation
was reproduced on macOS x86_64; implementation tests also pass on macOS ARM64.
The reviewed suite contains 39 passing tests.

**This is an educational prototype with a confirmed IBE confidentiality
weakness. Do not use it to protect real sensitive information.** In the tested
Charm 0.62/MNT224 implementation, the mask is too short for the encoded AES
key, leaving at least 32 AES session-key bits visible in ciphertext. Full
session-key recovery was not demonstrated. The binary-safe adapter fixes byte
conversion; it does not fix this masking weakness.

Charm's G2 membership predicate also rejects legitimately generated elements
in both tested environments. The JSON reader checks element type and canonical
encoding but does not establish subgroup validity or safe handling of arbitrary
hostile point encodings. Neither workflow provides replay protection, forward
secrecy or sender authentication. See the [security findings](deliverables/security_findings.md).

## Installation

Use Python 3.11 and create a separate environment on each machine. Do not copy
`.venv` or native libraries between ARM64 and x86_64.

Charm requires native GMP, PBC and OpenSSL dependencies. Follow the
[Charm installation instructions](https://github.com/JHUISI/charm#installation)
for your operating system, then run from the repository root:

```sh
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m examples.ibe_smoke_test
```

The distribution is `charm-crypto-framework`, not the older `charm-crypto`
package. Exact Python dependency versions recorded on each machine are in
[requirements-local-arm64.txt](requirements-local-arm64.txt) and
[requirements-local-x86_64.txt](requirements-local-x86_64.txt). These contain
package versions, not architecture-specific binaries. Native dependency
versions and build details are recorded separately in
[SETUP_STATUS.md](SETUP_STATUS.md) and the
[evaluation environment](deliverables/environment.json).

The optional Homebrew helper is sourced with `source activate_env.sh` after
creating `.venv`; it assumes execution from the repository root. Its paths
are discovered with Homebrew and are not a cross-platform installer.

## Run the demonstrations

With `.venv` activated, run commands from the repository root:

| Command | Demonstrates |
| --- | --- |
| `python -m examples.ibe_smoke_test` | Deferred key issuance and exact binary session-key recovery |
| `python -m examples.hybrid_demo` | IBE/AES-GCM encryption, decryption and payload-tampering rejection |
| `python -m examples.certificate_baseline_demo` | Local CA, validated email certificate and RSA/AES-GCM encryption |
| `python -m examples.simulated_authorization_demo` | Code-gated key issuance with a labeled simulated inbox |
| `python -m examples.serialization_demo` | Save/load/decrypt an IBE JSON envelope |
| `python -m examples.certificate_serialization_demo` | Save/load/decrypt a certificate-baseline JSON envelope |

Serialization demos create `artifacts/message.json` and
`artifacts/certificate-message.json`. They refuse to overwrite existing files.
Pass a new destination on subsequent runs:

```sh
python -m examples.serialization_demo artifacts/ibe-run2.json
python -m examples.certificate_serialization_demo artifacts/rsa-run2.json
```

Keys and public parameters remain in memory. Saving an envelope does not save
the keys needed to decrypt it after restarting Python. Cross-host envelope/key
interoperability has not been verified; successful local runs on two
architectures do not establish that interoperability.

## How the workflows work

### Identity-based encryption

The sender encrypts a fresh random AES key using public PKG parameters and the
recipient's email identity, then encrypts the message with AES-GCM. The PKG can
issue the matching private key after the ciphertext has been created. The
recipient recovers the AES key and authenticates/decrypts the message.

`ibe_project/identity.py` implements a restricted ASCII email policy: strip
surrounding whitespace, lowercase the domain, and preserve local-part case,
dots and tags. IBE identities include the prefix `csci4041:email-ibe:v1:`.
Formatting an identity does not verify mailbox ownership.

`ibe_project/key_encoding.py` prefixes each 32-byte AES key with `0x01`.
`ibe_project/boneh_franklin.py` uses explicit big-endian byte/integer conversion
to preserve leading and embedded zero bytes. This encoding adjustment is
separate from the unresolved masking weakness described above.

The configuration is MNT224 with Charm `secparam=1024`. That setting does not
mean 1024-bit security. Use one IBE workflow/group configuration per process:
upstream Charm stores group/hash state in module globals.

### Certificate-based baseline

The recipient generates an RSA-2048 key pair. A trusted local CA signs a
certificate binding the email address to the recipient's public key. The
sender validates the certificate against an independently trusted root, then
wraps a fresh AES key with RSA-OAEP using SHA-256/MGF1-SHA256. AES-256-GCM
encrypts the message.

Validation checks signatures, validity, canonical email SAN, CA authority,
key usage, purpose and the supported certificate profile. This is a single
pinned root with directly signed leaf certificates, not a general X.509 path
validator. Certificate issuance is a trusted/simulated operation; no real
ownership check, certificate discovery, intermediate chain or revocation
service is implemented. Details: [CERTIFICATE_BASELINE.md](CERTIFICATE_BASELINE.md).

The PKG can derive recipient private keys, creating inherent key escrow.
The CA signs public-key bindings without deriving recipient private keys;
CA compromise can authorize fraudulent bindings but does not by itself
recover historical ciphertext under genuine recipient keys.

### Authorization and email delivery

`VerifiedPKG` in `ibe_project/email_verification.py` gates private-key issuance
on an eight-digit code with a ten-minute lifetime, five attempts and single-use
enforcement. Request limits are process-local and reset on restart. The direct
`IBEWorkflow.issue_key()` method is an internal trusted operation that bypasses
this gate and must not be exposed to untrusted clients.

The presentation uses simulated email delivery. Its console inbox demonstrates
the authorization gate, not control of a real mailbox. SMTP delivery is also
implemented, but live delivery remains unverified and requires configuration:

```sh
python -m examples.email_verification_demo
```

See [EMAIL_VERIFICATION.md](EMAIL_VERIFICATION.md). Credentials and real private
keys must not be committed. No remote PKG or secure remote key-delivery service
is deployed.

## Tests and security experiments

```sh
python -m unittest discover -s tests -v
python -m experiments.check_masking
python -m experiments.check_group_membership
```

The 39 tests cover functional recovery, deferred enrollment, wrong recipients,
tampering, certificate validation, serialization, authorization logic, replay,
key/authority compromise and certificate expiration. A test confirming replay
or compromise behavior documents a limitation rather than proving protection.
Functional tests do not establish cryptographic security.

- [Threat model](deliverables/documentation/THREAT_MODEL.md)
- [Test matrix](deliverables/documentation/TEST_MATRIX.md)
- [Security findings](deliverables/security_findings.md)
- [Recorded masking experiment](results/masking.txt)
- [Recorded membership experiment](results/group_membership.txt)

## Evaluation results

Recorded performance measurements were collected on the same macOS x86_64
Intel Core i7-9750H host using Python 3.11.15, Charm 0.62 and cryptography 50.0.2.
The data contains 2,860 timing samples across 31 groups, 200 ciphertext-size
measurements and 180 credential-size measurements: 3,240 measurements total.

| Metric | IBE | Certificate-based RSA |
| --- | --- | --- |
| Median authority setup | 28.105 ms | 31.244 ms |
| Median recipient key issuance/generation | 1.185 ms | 29.254 ms |
| Additional median certificate issuance | Not required | 0.620 ms |
| Median encryption, across tested message sizes | 24.81–26.26 ms | 0.196–0.454 ms, including validation |
| Median decryption, across tested message sizes | 21.69–22.97 ms | 0.536–0.789 ms |
| Median empty-message JSON envelope | 734 B | 633 B |
| Median 1 MiB-message JSON envelope | 1,398,834 B | 1,398,733 B |

Payload sizes were 0, 128, 1,024, 16,384 and 1,048,576 bytes. Certificate
validation had a median of 0.117 ms and was also measured separately.
JSON sizes include encoding and metadata; certificates and public-parameter
distribution are accounted for separately. The credential-distribution graphs
are projections from measured sizes, not network experiments.

**These configurations are not established as security-equivalent.** Timings
apply to the tested implementation/environment, including its IBE weakness.
They exclude network delivery, certificate discovery and human verification.
IBE issuance and RSA key generation are different enrollment operations; the
table separates the additional certificate-issuance cost. Credential sizes
use different formats (Charm serialization versus DER), not equal-strength
cryptographic representations.

- [Evaluation summary](deliverables/summary.md)
- [Performance findings](deliverables/performance_findings.md)
- [Benchmark methodology](deliverables/documentation/BENCHMARK_METHODOLOGY.md)
- [Environment and provenance](deliverables/environment.json)
- [Raw timings](deliverables/timings.csv) and [timing summary](results/timing_summary.csv)
- [Raw ciphertext sizes](deliverables/sizes.csv) and [size summary](results/size_summary.csv)
- [Raw credential sizes](results/credentials.csv) and [credential summary](results/credential_summary.csv)
- [Presentation graphs](ibe_presentation_graphs/)

## Reproduce benchmarks

```sh
python -m benchmarks.benchmark --quick
python -m benchmarks.benchmark
python -m benchmarks.measure_sizes
python -m benchmarks.measure_credentials
```

Run both schemes on the same host. The quick timing run writes to
`results/quick/`; full commands write or overwrite CSVs under `results/`,
including tracked summaries/credential data. Use a separate checkout for new
measurements to preserve the recorded evaluation. Original submitted timing
and ciphertext-size samples are under `deliverables/`; scripts produce fresh
samples under `results/`. Do not silently replace the recorded x86_64 results
with a new machine's results.

The benchmark measures validation, normal certificate encryption and
prevalidated encryption separately. `encrypt_prevalidated` skips trust and
expiry checks and is a benchmark primitive, not the complete sender workflow.
See [TEAMMATE_HANDOFF.md](TEAMMATE_HANDOFF.md) for API and measurement details.

## Repository guide

| Location | Contents |
| --- | --- |
| `ibe_project/` | Encryption workflows, identity policy, authorization and JSON codecs |
| `examples/` | Interactive and command-line demonstrations |
| `tests/` | Implementation and security-evaluation tests |
| `experiments/` | Upstream masking and group-membership investigations |
| `benchmarks/` | Timing, ciphertext-size and credential-size harnesses |
| `deliverables/` | Reviewed reports, raw timing/size samples and environment record |
| `results/` | Evaluation logs, summaries and credential samples |
| `ibe_presentation_graphs/` | Generated presentation figures |

## References

- [Charm framework](https://github.com/JHUISI/charm)
- [Charm Boneh–Franklin implementation](https://github.com/JHUISI/charm/blob/dev/charm/schemes/ibenc/ibenc_bf01.py)
- [Cryptography X.509 tutorial](https://cryptography.io/en/latest/x509/tutorial/)
- [Cryptography RSA documentation](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/)
