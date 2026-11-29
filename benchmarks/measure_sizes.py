# Ciphertext size benchmark


import csv
import statistics
from pathlib import Path

from ibe_project.hybrid import IBEWorkflow
from ibe_project.certificate_baseline import CertificateBaseline

from ibe_project.serialization import dumps as ibe_dumps
from ibe_project.serialization import loads as ibe_loads

from ibe_project.certificate_serialization import dumps as rsa_dumps
from ibe_project.certificate_serialization import loads as rsa_loads


EMAIL = "bob@example.com"

PAYLOAD_SIZES = [
    0,
    128,
    1024,
    16384,
    1048576,
]

REPETITIONS = 20
RESULTS_DIR = Path("results")


def record_size(rows, scheme, message, serialized, trial):

    plaintext_size = len(message)
    serialized_size = len(serialized)

    rows.append({
        "scheme": scheme,
        "payload_bytes": plaintext_size,
        "trial": trial,
        "serialized_bytes": serialized_size,
        "overhead_bytes": serialized_size - plaintext_size,
        "expansion_ratio": (
            serialized_size / plaintext_size
            if plaintext_size > 0
            else None
        ),
    })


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
            row["payload_bytes"],
        )

        grouped.setdefault(key, []).append(
            row["serialized_bytes"]
        )

    summary = []

    for (scheme, size), samples in grouped.items():

        median_size = statistics.median(samples)

        summary.append({
            "scheme": scheme,
            "payload_bytes": size,
            "trials": len(samples),
            "median_serialized_bytes": median_size,
            "mean_serialized_bytes": statistics.mean(samples),
            "min_serialized_bytes": min(samples),
            "max_serialized_bytes": max(samples),
            "median_overhead_bytes": median_size - size,
            "median_expansion_ratio": (
                median_size / size if size > 0 else None
            ),
        })

        print(
            f"{scheme:5} | "
            f"{size:>10,} B plaintext | "
            f"{median_size:>12,.1f} B serialized | "
            f"{median_size - size:>12,.1f} B overhead"
        )

    return summary


def main():

    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    rows = []

    print("IBE vs. Certificate-Based RSA")
    print("Ciphertext Size Benchmark")
    print("=" * 75)
    print(f"Repetitions per scheme and size: {REPETITIONS}")

    # IBE setup
    ibe = IBEWorkflow()

    public, master = ibe.setup()
    ibe_key = ibe.issue_key(master, EMAIL)

    # RSA setup
    rsa = CertificateBaseline()

    ca = rsa.setup()
    rsa_key = rsa.generate_recipient_key()

    cert = rsa.issue_certificate(
        ca,
        EMAIL,
        rsa_key.public_key(),
    )

    for size in PAYLOAD_SIZES:

        message = b"x" * size

        print(f"\nMeasuring payload: {size:,} bytes")

        for trial in range(1, REPETITIONS + 1):

            # IBE encryption and serialization
            ibe_envelope = ibe.encrypt(
                public,
                EMAIL,
                message,
            )

            ibe_serialized = ibe_dumps(
                ibe.group,
                ibe_envelope,
            )

            ibe_loaded = ibe_loads(
                ibe.group,
                ibe_serialized,
            )

            recovered = ibe.decrypt(
                public,
                ibe_key,
                ibe_loaded,
            )

            assert recovered == message, (
                "IBE serialization round trip failed"
            )

            record_size(
                rows,
                "IBE",
                message,
                ibe_serialized,
                trial,
            )

            # RSA encryption and serialization
            rsa_envelope = rsa.encrypt(
                ca.certificate,
                cert,
                EMAIL,
                message,
            )

            rsa_serialized = rsa_dumps(
                rsa_envelope,
            )

            rsa_loaded = rsa_loads(
                rsa_serialized,
            )

            recovered = rsa.decrypt(
                rsa_key,
                rsa_loaded,
            )

            assert recovered == message, (
                "RSA serialization round trip failed"
            )

            record_size(
                rows,
                "RSA",
                message,
                rsa_serialized,
                trial,
            )

    print("\n=== Size Summary ===")

    summary = summarize(rows)

    save_csv(
        RESULTS_DIR / "sizes.csv",
        rows,
    )

    save_csv(
        RESULTS_DIR / "size_summary.csv",
        summary,
    )

    print(f"\nTotal measurements: {len(rows)}")
    print("Raw results saved to results/sizes.csv")
    print("Summary saved to results/size_summary.csv")
    print("Size benchmark completed successfully.")


if __name__ == "__main__":
    main()
