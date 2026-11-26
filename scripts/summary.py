"""Recompute summary statistics directly from the per-transfer measurements."""
import csv
from collections import defaultdict
from pathlib import Path
from statistics import median
import sys


def main():
    trials = defaultdict(list)
    with Path(sys.argv[1]).open() as source:
        for row in csv.DictReader(source, delimiter="\t"):
            trials[row["trial"]].append(row)
    with Path(sys.argv[2]).open("w", newline="") as out:
        rows = csv.writer(out, delimiter="\t", lineterminator="\n")
        rows.writerow((
            "trial", "samples", "cycles_min", "cycles_median", "cycles_max",
            "under_500000", "witness_bytes", "cell_occupied_ckb",
            "sign_median_us", "native_verify_median_us", "vm_verify_median_us",
        ))
        for trial, samples in trials.items():
            assert [int(row["sample"]) for row in samples] == list(range(32))
            cycles = [int(row["cycles"]) for row in samples]
            witness = {int(row["witness_bytes"]) for row in samples}
            occupied = {
                int(row[col])
                for row in samples
                for col in ("input_occupied_shannons", "recipient_occupied_shannons", "change_occupied_shannons")
            }
            assert len(witness) == len(occupied) == 1
            sign = median(int(row["sign_total_ns"]) / int(row["native_repeats"]) for row in samples)
            native = median(int(row["native_verify_total_ns"]) / int(row["native_repeats"]) for row in samples)
            vm = median(int(row["vm_verify_ns"]) for row in samples)
            rows.writerow((
                trial, len(samples), min(cycles), median(cycles), max(cycles),
                sum(c < 500_000 for c in cycles), witness.pop(), occupied.pop() / 100_000_000,
                f"{sign / 1000:.3f}", f"{native / 1000:.3f}", f"{vm / 1000:.3f}",
            ))


if __name__ == "__main__":
    main()
