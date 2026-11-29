
import argparse
import csv
import statistics
import time
from pathlib import Path

from ibe_project.hybrid import IBEWorkflow
from ibe_project.certificate_baseline import CertificateBaseline


EMAIL = "bob@example.com"

PAYLOAD_SIZES = [
    0,
    128,
    1024,
    16384,
    1048576,
]

WARMUPS = 5
REPETITIONS = 100
SETUP_REPETITIONS = 20

RESULTS_DIR = Path("results")


def measure(
    scheme,
    operation,
    function,
    repetitions,
    rows,
    payload_bytes=None,
    verify=None,
):
    """Measure one operation independently."""

    for _ in range(WARMUPS):
        result = function()

        if verify is not None:
            verify(result)

    samples = []

    for trial in range(1, repetitions + 1):

        start = time.perf_counter_ns()
        result = function()
        end = time.perf_counter_ns()

        elapsed = end - start

        # Correctness checks are outside the timed interval.
        if verify is not None:
            verify(result)

        samples.append(elapsed)

        rows.append({
            "scheme": scheme,
            "operation": operation,
            "payload_bytes": payload_bytes,
            "trial": trial,
            "elapsed_ns": elapsed,
            "elapsed_ms": elapsed / 1_000_000,
        })

    median_ms = statistics.median(samples) / 1_000_000

    print(
        f"{scheme:5} | "
        f"{operation:25} | "
        f"{str(payload_bytes):>8} bytes | "
        f"{median_ms:10.4f} ms"
    )

    return result


def verify_plaintext(actual, expected):
    if actual != expected:
        raise AssertionError("Plaintext recovery failed")


def benchmark_authorities(ibe, rsa, rows):

    public, master = measure(
        "IBE",
        "authority_setup",
        ibe.setup,
        SETUP_REPETITIONS,
        rows,
    )

    ca = measure(
        "RSA",
        "authority_setup",
        rsa.setup,
        SETUP_REPETITIONS,
        rows,
    )

    return public, master, ca


def benchmark_enrollment(ibe, rsa, master, ca, rows):

    ibe_key = measure(
        "IBE",
        "recipient_key_issuance",
        lambda: ibe.issue_key(master, EMAIL),
        REPETITIONS,
        rows,
    )

    rsa_key = measure(
        "RSA",
        "recipient_key_generation",
        rsa.generate_recipient_key,
        SETUP_REPETITIONS,
        rows,
    )

    rsa_public_key = rsa_key.public_key()

    cert = measure(
        "RSA",
        "certificate_issuance",
        lambda: rsa.issue_certificate(
            ca,
            EMAIL,
            rsa_public_key,
        ),
        REPETITIONS,
        rows,
    )

    measure(
        "RSA",
        "certificate_validation",
        lambda: rsa.validate_certificate(
            ca.certificate,
            cert,
            EMAIL,
        ),
        REPETITIONS,
        rows,
    )

    return ibe_key, rsa_key, cert


def benchmark_ibe(
    ibe,
    public,
    ibe_key,
    message,
    rows,
):

    size = len(message)

    envelope = measure(
        "IBE",
        "encryption",
        lambda: ibe.encrypt(
            public,
            EMAIL,
            message,
        ),
        REPETITIONS,
        rows,
        payload_bytes=size,
        verify=lambda result: verify_plaintext(
            ibe.decrypt(public, ibe_key, result),
            message,
        ),
    )

    measure(
        "IBE",
        "decryption",
        lambda: ibe.decrypt(
            public,
            ibe_key,
            envelope,
        ),
        REPETITIONS,
        rows,
        payload_bytes=size,
        verify=lambda result: verify_plaintext(
            result,
            message,
        ),
    )


def benchmark_rsa(
    rsa,
    ca,
    cert,
    rsa_key,
    message,
    rows,
):

    size = len(message)

    envelope = measure(
        "RSA",
        "encryption",
        lambda: rsa.encrypt(
            ca.certificate,
            cert,
            EMAIL,
            message,
        ),
        REPETITIONS,
        rows,
        payload_bytes=size,
        verify=lambda result: verify_plaintext(
            rsa.decrypt(rsa_key, result),
            message,
        ),
    )

    # Validate immediately before the crypto-only batch.
    validated = rsa.validate_certificate(
        ca.certificate,
        cert,
        EMAIL,
    )

    measure(
        "RSA",
        "encryption_prevalidated",
        lambda: rsa.encrypt_prevalidated(
            validated,
            message,
        ),
        REPETITIONS,
        rows,
        payload_bytes=size,
        verify=lambda result: verify_plaintext(
            rsa.decrypt(rsa_key, result),
            message,
        ),
    )

    measure(
        "RSA",
        "decryption",
        lambda: rsa.decrypt(
            rsa_key,
            envelope,
        ),
        REPETITIONS,
        rows,
        payload_bytes=size,
        verify=lambda result: verify_plaintext(
            result,
            message,
        ),
    )


def save_raw_results(rows):

    path = RESULTS_DIR / "timings.csv"

    fields = [
        "scheme",
        "operation",
        "payload_bytes",
        "trial",
        "elapsed_ns",
        "elapsed_ms",
    ]

    with path.open("w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields,
        )

        writer.writeheader()
        writer.writerows(rows)

    print(f"\nRaw results saved to {path}")


def save_summary(rows):

    grouped = {}

    for row in rows:

        key = (
            row["scheme"],
            row["operation"],
            row["payload_bytes"],
        )

        grouped.setdefault(key, []).append(
            row["elapsed_ms"]
        )

    summary = []

    for key, samples in grouped.items():

        scheme, operation, size = key

        q1, median, q3 = statistics.quantiles(
            samples,
            n=4,
            method="inclusive",
        )

        summary.append({
            "scheme": scheme,
            "operation": operation,
            "payload_bytes": size,
            "trials": len(samples),
            "mean_ms": statistics.mean(samples),
            "median_ms": median,
            "min_ms": min(samples),
            "max_ms": max(samples),
            "q1_ms": q1,
            "q3_ms": q3,
            "stddev_ms": statistics.stdev(samples),
        })

    path = RESULTS_DIR / "timing_summary.csv"

    with path.open("w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(summary[0].keys()),
        )

        writer.writeheader()
        writer.writerows(summary)

    print(f"Summary saved to {path}")


def main():

    global REPETITIONS
    global SETUP_REPETITIONS
    global RESULTS_DIR

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run a short benchmark for testing",
    )

    args = parser.parse_args()

    if args.quick:
        REPETITIONS = 10
        SETUP_REPETITIONS = 5
        RESULTS_DIR = Path("results/quick")

    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    rows = []

    print("IBE vs. Certificate-Based RSA")
    print("Performance Benchmark")
    print("=" * 75)
    print(f"Warmups: {WARMUPS}")
    print(f"Repetitions: {REPETITIONS}")
    print(f"Setup repetitions: {SETUP_REPETITIONS}")

    ibe = IBEWorkflow()
    rsa = CertificateBaseline()

    print("\n=== Authority Setup ===")

    public, master, ca = benchmark_authorities(
        ibe,
        rsa,
        rows,
    )

    print("\n=== Recipient Enrollment ===")

    ibe_key, rsa_key, cert = benchmark_enrollment(
        ibe,
        rsa,
        master,
        ca,
        rows,
    )

    for index, size in enumerate(PAYLOAD_SIZES):

        # Identical plaintext for both schemes.
        message = b"x" * size

        print(f"\n=== Payload: {size} bytes ===")

        # Alternate order to reduce systematic bias.
        if index % 2 == 0:

            benchmark_ibe(
                ibe, public, ibe_key, message, rows
            )

            benchmark_rsa(
                rsa, ca, cert, rsa_key, message, rows
            )

        else:

            benchmark_rsa(
                rsa, ca, cert, rsa_key, message, rows
            )

            benchmark_ibe(
                ibe, public, ibe_key, message, rows
            )

    save_raw_results(rows)
    save_summary(rows)

    print(f"\nTotal timed samples: {len(rows)}")
    print("Benchmark completed successfully.")


if __name__ == "__main__":
    main()
