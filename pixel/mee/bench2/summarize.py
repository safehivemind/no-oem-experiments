#!/usr/bin/env python3
import argparse
import csv
import math
from collections import defaultdict
from pathlib import Path
from statistics import median, quantiles

CONFIG = ("region_bytes", "block", "arity", "height", "mode", "pattern", "op", "cpu")
IMPLS = ("mee", "plain", "memcpy", "ctr_only", "cmac_only")
FIELDS = (*CONFIG, "iters", "active_blocks", "tree_blocks", "tree_payload_bytes",
          "impl", "reps", "median_ns_per_block",
          "iqr_ns_per_block", "median_MB_per_s", "iqr_MB_per_s",
          "mee_over_plain", "mee_over_memcpy")


def stats(samples, column):
    values = [sample[column] for sample in samples.values()]
    q1, _, q3 = quantiles(values, n=4, method="inclusive") if len(values) > 1 else (
        values[0], values[0], values[0])
    return median(values), q3 - q1


def summarize(path):
    groups = defaultdict(lambda: defaultdict(dict))
    with path.open(newline="") as source:
        for row in csv.DictReader(source):
            key = tuple(row[name] for name in (*CONFIG, "iters"))
            impl, rep = row["impl"], int(row["rep"])
            values = float(row["ns_per_block"]), float(row["MB_per_s"])
            samples = groups[key][impl]
            if impl not in IMPLS or rep < 1 or rep in samples or any(
                not math.isfinite(value) or value <= 0 for value in values
            ):
                raise ValueError(f"invalid or duplicate sample for {key}, {impl}, rep {rep}")
            samples[rep] = values
    if not groups:
        raise ValueError("no samples")
    rows = []
    for key, group in sorted(groups.items()):
        region, block, arity, height = map(int, key[:4])
        if block <= 0 or region <= 0 or region % block or arity != 8 or not 1 <= height <= 6:
            raise ValueError(f"invalid single-tree geometry for {key}")
        active_blocks = region // block
        tree_blocks = arity ** height
        payload = tree_blocks * block
        if active_blocks > tree_blocks or payload >= 512 * 1024 * 1024:
            raise ValueError(f"single-tree capacity or allocation exceeded for {key}")
        if set(group) != set(IMPLS):
            raise ValueError(f"missing implementations for {key}")
        reps = len(group["mee"])
        if any(set(samples) != set(range(1, reps + 1)) for samples in group.values()):
            raise ValueError(f"incomplete repetitions for {key}")
        timings = {impl: stats(samples, 0) for impl, samples in group.items()}
        for impl in IMPLS:
            slowdown = tuple(timings["mee"][0] / timings[base][0]
                             for base in ("plain", "memcpy")) if impl == "mee" else ("", "")
            rows.append((*key, active_blocks, tree_blocks, payload, impl, reps,
                         *timings[impl], *stats(group[impl], 1), *slowdown))
    return rows


def main():
    parser = argparse.ArgumentParser(description="Summarize MEE benchmark CSV")
    parser.add_argument("results", type=Path)
    path = parser.parse_args().results
    try:
        rows = summarize(path)
        with path.with_name("summary.csv").open("w", newline="") as output:
            writer = csv.writer(output)
            writer.writerow(FIELDS)
            writer.writerows(rows)
        with path.with_name("summary.md").open("w") as output:
            output.write("| " + " | ".join(FIELDS) + " |\n")
            output.write("| " + " | ".join("---" for _ in FIELDS) + " |\n")
            for row in rows:
                cells = (f"{item:.6g}" if isinstance(item, float) else str(item) for item in row)
                output.write("| " + " | ".join(cells) + " |\n")
    except (OSError, ValueError, TypeError, KeyError, csv.Error) as error:
        parser.exit(1, f"summarize: {error}\n")


if __name__ == "__main__":
    main()
