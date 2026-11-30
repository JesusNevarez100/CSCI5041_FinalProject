
import csv
import statistics
from pathlib import Path

from charm.core.engine.util import objectToBytes

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    PublicFormat,
    NoEncryption,
)

from ibe_project.hybrid import IBEWorkflow
from ibe_project.certificate_baseline import CertificateBaseline


EMAIL = "bob@example.com"
REPETITIONS = 20
RESULTS_DIR = Path("results")


def record(rows, scheme, credential, category, data, trial):

    rows.append({
        "scheme": scheme,
        "credential": credential,
        "category": category,
        "trial": trial,
        "size_bytes": len(data),
    })


def measure_ibe(rows, trial, ibe):

    public, master = ibe.setup()
    private_key = ibe.issue_key(master, EMAIL)

    record(
        rows,
        "IBE",
        "public_parameters",
        "authority_public",
        objectToBytes(public, ibe.group),
        trial,
    )

    record(
        rows,
        "IBE",
        "master_secret",
        "authority_private",
        objectToBytes(master, ibe.group),
        trial,
    )

    record(
        rows,
        "IBE",
        "recipient_private_key",
        "recipient_private",
        objectToBytes(private_key, ibe.group),
        trial,
    )

    record(
        rows,
        "IBE",
        "recipient_identity",
        "recipient_public",
        EMAIL.encode("utf-8"),
        trial,
    )


def measure_rsa(rows, trial, rsa):

    ca = rsa.setup()

    private_key = rsa.generate_recipient_key()
    public_key = private_key.public_key()

    certificate = rsa.issue_certificate(
        ca,
        EMAIL,
        public_key,
    )

    record(
        rows,
        "RSA",
        "ca_certificate",
        "authority_public",
        ca.certificate.public_bytes(Encoding.DER),
        trial,
    )

    record(
        rows,
        "RSA",
        "ca_private_key",
        "authority_private",
        ca.private_key.private_bytes(
            Encoding.DER,
            PrivateFormat.PKCS8,
            NoEncryption(),
        ),
        trial,
    )

    record(
        rows,
        "RSA",
        "recipient_private_key",
        "recipient_private",
        private_key.private_bytes(
            Encoding.DER,
            PrivateFormat.PKCS8,
            NoEncryption(),
        ),
        trial,
    )

    record(
        rows,
        "RSA",
        "recipient_public_key",
        "recipient_public",
        public_key.public_bytes(
            Encoding.DER,
            PublicFormat.SubjectPublicKeyInfo,
        ),
        trial,
    )

    record(
        rows,
        "RSA",
        "recipient_certificate",
        "recipient_public",
        certificate.public_bytes(Encoding.DER),
        trial,
    )


def save_csv(path, rows):

    with path.open("w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0].keys()),
        )

        writer.writeheader()
        writer.writerows(rows)


def summarize(rows):

    grouped = {}

    for row in rows:

        key = (
            row["scheme"],
            row["credential"],
            row["category"],
        )

        grouped.setdefault(key, []).append(
            row["size_bytes"]
        )

    summary = []

    for (scheme, credential, category), samples in grouped.items():

        median_size = statistics.median(samples)

        summary.append({
            "scheme": scheme,
            "credential": credential,
            "category": category,
            "trials": len(samples),
            "median_bytes": median_size,
            "mean_bytes": statistics.mean(samples),
            "min_bytes": min(samples),
            "max_bytes": max(samples),
        })

        print(
            f"{scheme:5} | "
            f"{credential:25} | "
            f"{median_size:10,.1f} bytes"
        )

    return summary


def main():

    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    rows = []

    print("IBE vs. Certificate-Based RSA")
    print("Credential Storage Benchmark")
    print("=" * 75)
    print(f"Repetitions: {REPETITIONS}")

    ibe = IBEWorkflow()
    rsa = CertificateBaseline()

    for trial in range(1, REPETITIONS + 1):

        measure_ibe(rows, trial, ibe)
        measure_rsa(rows, trial, rsa)

        print(f"Completed trial {trial}/{REPETITIONS}")

    print("\n=== Credential Size Summary ===")

    summary = summarize(rows)

    assert len(rows) == REPETITIONS * 9
    assert len(summary) == 9

    save_csv(
        RESULTS_DIR / "credentials.csv",
        rows,
    )

    save_csv(
        RESULTS_DIR / "credential_summary.csv",
        summary,
    )

    print(f"\nTotal measurements: {len(rows)}")
    print("Raw results saved to results/credentials.csv")
    print("Summary saved to results/credential_summary.csv")
    print("Credential benchmark completed successfully.")


if __name__ == "__main__":
    main()
