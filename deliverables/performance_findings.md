# Performance Evaluation Findings

# Experimental Summary

Our performance evaluation compared the Boneh-Franklin IBE implementation with a certificate-based RSA-2048 baseline. Both implementations used AES-256-GCM for payload encryption. 

Five plaintext sizes ranging from zero bytes to one mebibyte were evaluated. The timing summary reports 2,860 measurements from 31 measurement groups. The ciphertext size evaluation collected 200 measurements from 10 groups. 

# Authority Setup

Our first finding is in regards to authority setup. The median IBE authority setup needed 28.105 ms, compared to the RSA certificate authority setup, which needed 31.244 ms. These results suggest comparable setup costs in the tested environment, with greater variability in the RSA implementation. 

# Recipient Enrollment

The IBE private-key issuance had a median of 1.185 ms. The RSA recipient key generation had a median of 29.254 ms, while certificate issuance required an additional 0.620 ms median. This means that the IBE prvate-key issuance was approximately 24.7 times faster than RSA recipient key generation. These measurements do not take email verification, network communication, and human interaction into account. 

# Encryption Performance

IBE median encryption latency:  24.81-26.26 ms. 

RSA median encryption latency, including certificate validation: 0.196-0.454 ms. 

Our RSA encryption implementation was around 55-127 times faster than our IBE encryption implementation across the tested payload sizes. 

The IBE encryption latency did remain relatively constant as plaintext size increased, which is consistent with pairing-based key-wrapping operations dominating computational cost. 

# Decryption Performance

IBE median decryption latency: 21.69-22.97 ms.

RSA median decryption latency: 0.536-0.789 ms.

RSA decryption was about 28-43 times faster than IBE decryption.

# Certificate Validation

RSA certificate validation median: 0.117 ms.

Prevalidated RSA encryption showed lower latency than encryption including certificate validation. This experiment did not include communication costs of discovering and obtaining a recipient's certificate. 

# Communication Overhead

The median serialized IBE ciphertext was shown to be consistently 101 bytes larger than the corresponding RSA ciphertext. Both implementations exhibited around 33.4% total serialization overhead for the largest payload, consistent with Base64 encoding dominating communication overhead. 

Empty Plaintext median serialized ciphertext:

IBE: 734 bytes.
RSA: 633 bytes.

One MiB median serialized plaintext:

IBE: 1,398,834 bytes.
RSA: 1,398,733 bytes.

# Credential Storage and Distribution

The credential storage evaluation collected 180 measurements from nine credential categories using 20 independent authority and recipient configurations. 

| Credential | IBE | RSA | 
| --- | --- | --- |
| Authority public material | 568 bytes | 762 bytes |
| Authority private material | 184 bytes | 1217 bytes| 
| Recipient private key | 248 bytes | 1217 bytes |
| Recipient public key | Derived from identity | 294 bytes |
| Recipient certificate | Not required | 798 bytes |

Our results show that IBE recipient private keys were about 79.6% smaller than RSA recipient keys in the tested formats. IBE authority public material was about 25.5% smaller than the RSA CA certificate. 

IBE allows sender to reuse single set of authenticated public parameters across ultiple recipients. The sender does not need to obtain a recipient-specific certificate before encryption. 

# Limitations

The tested implementations are not established as providing equivalent cryptographic security strengths. These results are specific to the tested software versions, hardware environment, cryptographic configuration, and implementation revision. They do not include network communication, email delivery, certificate discovery, human verification delays, and credential distribution overhead. 

# Conclusion

Certificate-based RSA demonstrated much faster encryption and decryption speeds, with slightly lower serialized ciphertext overhead. IBE demonstrated faster private-key issuance and eliminated the requirement for a recipient-specific certification before encryption. 

IBE's main benefit is its simplified recipient key-distribution model rather than superior per-message computational performance. 

# Evidence

deliverables/timings.csv
results/timing_summary.csv
deliverables/sizes.csv
results/size_benchmark_log.txt
results/benchmark_environment.txt
results/credentials.csv
results/credential_summary.csv
results/credential_benchmark_log.txt
deliverables/documentation/BENCHMARK_METHODOLOGY.md

