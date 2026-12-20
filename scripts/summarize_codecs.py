"""Summarize two uninstrumented timing runs and a separate allocation run."""

import csv
from itertools import product
from statistics import median
import sys


CASES = (
    "tick",
    "book",
    "numbers",
    "numbers_12b",
    "numbers_bare",
    "words",
    "blob",
    "shared",
    "borrowed",
)
PHASES = ("encode", "decode", "tcp", "mtls")
CODECS = ("raf_binary", "wincode")


def load(path, instrumented):
    trials = range(1, 3 if instrumented else 7)
    expected = set(product(CASES, PHASES, CODECS, trials))
    rows = {}
    with open(path, newline="", encoding="utf-8") as data:
        for row in csv.DictReader(data):
            key = (row["case"], row["phase"], row["codec"], int(row["trial"]))
            if key not in expected:
                raise ValueError(f"{path} has a duplicate or unknown measurement {key}")
            expected.remove(key)
            if int(row["iterations"]) <= 3 or bool(row["allocs_per_op"]) != instrumented:
                raise ValueError(f"{path} has the wrong measurement mode")
            rows[key] = row
    if expected:
        raise ValueError(f"{path} is missing {len(expected)} measurements")
    return rows


def summarize(first, second, allocations):
    runs = [load(first, False), load(second, False)]
    counts = load(allocations, True)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["case", "phase", "codec", "body_bytes", "median_ns",
                     "p50_ns", "p99_ns", "allocs_per_op", "run1_ops_s", "run2_ops_s"])
    for case, phase in product(CASES, PHASES):
        iterations = set()
        for codec in CODECS:
            key = (case, phase, codec)
            samples = [[run[(*key, n)] for n in range(1, 7)] for run in runs]
            timed = samples[0] + samples[1]
            alloc = [counts[(*key, n)] for n in (1, 2)]
            rows = timed + alloc
            sizes = {int(row["body_bytes"]) for row in rows}
            iterations.update(int(row["iterations"]) for row in rows)
            if len(sizes) != 1 or len(iterations) != 1:
                raise ValueError(f"Unmatched workload for {key}")

            def mid(group, field):
                return round(median(float(row[field]) for row in group), 3)

            quantiles = ["", ""]
            if phase in ("tcp", "mtls"):
                quantiles = [mid(timed, name) for name in ("p50_ns", "p99_ns")]
            writer.writerow([*key, sizes.pop(), mid(timed, "ns_per_op"), *quantiles,
                             mid(alloc, "allocs_per_op"),
                             *(mid(sample, "ops_per_sec") for sample in samples)])


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: summarize_codecs.py run-1.csv run-2.csv allocations.csv")
    summarize(*sys.argv[1:])
