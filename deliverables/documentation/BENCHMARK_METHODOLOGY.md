# Performance Benchmark Methodology

# Objective

Compare the computational performance and communication overhead of email-based identity-based encryption to certificate-based RSA hybrid encryption.

# Experimental Environment

Both implementations are evaluated on the same macOS x86_64 computer using Python 3.11.15, Charm-Crypto 0.62, Cryptography 50.0.2, and PBC 1.0.0. Additional hardware pecifications, power configuration, dependency versions, and source revisions can be found in results/environment.txt.

# Cryptographic Configuration

IBE: Boneh-Franklin, MNT224, secparam=1024.
RSA: RSA-2048 with OAEP-SHA256 and local X.509 certificates.
Symmetric encryption: AES-256-GCM

There are no claims that these configurations provide equivalent security strengths. 

# Timing Method

Operations are measured using Python's time.perf_counter_ns(). 

Each measurement batch includes five warm-up iteratios, along with 100 measurements per operation. Expensive authority setup and RSA key generation operations, on the other hand, are easured 20 times. The same plaintext and recipient identity are used for both configurations.

# Payload Sizes

0, 128, 1024, 16384, 1048576 bytes

# Measured Operations

PKG setup
CA setup
IBE private-key issuance
RSA recipient key generation
Certificate issuance
Certificate validation
IBE hybrid encryption
RSA hybrid encryption with certificate validation
RSA hybrid encryption with prevalidated certificates
IBE hybrid decryption
RSA hybrid decryption

# Experimental Controls

Elements excluded from time intervals:

Fixture generation
file operations
printing
imports
correctness checks
Email delivery
Human verification delays

Plaintext recovery is verified outside the times interval. Every encryption uses the implementation's normal fresh session key and nonce generation. Scheme execution order changes between payload sizes to reduce systematic ordering bias. 

# Statistical Analysis

The raw timing samples are recorded in nanoseconds and milliseconds. Recorded statistics include the mean, median, minimum, maximum, first quartile, third quartile, and standard deviation. The median is the primary comparison metric.

# Ciphertext Size and Communication Overhead

Ciphertext size measurements use the same five plaintext sizes as the timing benchmark. For each encryption scheme and payload size, 20 independent ciphertexts are made using fresh session keys and nonces. Each ciphertext is serialized using the implementation's existing JSON serialization interface, with the length of the resulting byte sequences representing the serialized communication size. Each serialized ciphertext is deserialized and decrypted to verify the exact plaintext recovery. 

The original plaintext size in bytes, serialized ciphertext size in bytes, absolute overhead, and expansion ratio are all recorded. Expansion ratio is not included for empty plaintext. Minimum, maximum, mean, and median serialized ciphertext sizes are included in the summary statistics. 

This experiment includes JSON metadata, Base64 encoding, wrapped session keys, nonces, and authentication tags. transport protocol headers, email delivery overhead, certificate distribution, and public parameter distribution are not included. Credential and distribution costs are considered separately from message ciphertext overhead.

# Credential Storage and Distribution Overhead

The credential storage evaluation will find the serialized sizes of cryptographic material required by both implementations. 20 authority and recipient configurations are generated for each scheme. 

IBE Credentials:

PKG public parameters,
PKG master secret,
Recipient private key,
Recipient email identity.

IBE cryptographic objects will be serialized using Charm-Crypto's objectToBytes() utility. Email identities are represented using UTF-8 encoding. 

RSA Credentials:

CA certificate,
CA private key,
Recipient private key,
Recipient public key,
Recipient X.509 certificate.

RSA credentials are serialized using DER encoding. Private keys use PKCS38 while standalone public keys use SubjectPublicKeyInfo. 

Each credential will be serialized in memory, with its byte length being recorded. No actual private keys or master secrets are written to output files. The experiment gathers 180 measurements from nine credential categories. Statistics gathered include median, mean, minimum, and maximum serialized sizes. 

Authority storage, recipient storage, and public distribution costs are considered separately. IBE public parameters are shared across recipients, while RSA certificates are recipient-specific. Standalone RSA public-key sizes are reported independently but not added to certificate distribution costs since the certificate already contains the public key. 

# Limitations

The benchmark measures the implemented prototypes instead of theoretically equivalent configurations. The Boneh-Franklin masking weakness and G2 membership-validation limitation will be taken into account when discussing results. Any corrected implementation will be noted separately under the same experimental scheme. 

The prevalidated RSA encryption measurement excludes certificate validation and does not represent the complete sender workflow.

# Output

deliverables/timings.csv
results/timing_summary.csv
results/benchmark_log.txt

deliverables/sizes.csv
results/size_summary.csv
results/size_benchmark_log.txt

results/credentials.csv
results/credential_summary.csv
results/credential_benchmark_log.txt

Ciphertext size measurements are collected separately.