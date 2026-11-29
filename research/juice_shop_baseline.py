"""Measure a pinned Juice Shop checkout and verify the Rust scanner's outputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


BASELINE = Path(__file__).with_suffix(".json")
SCAN_OUTPUT = "scan.json"
INVENTORY_OUTPUTS = (
    "inventory/overview.json",
    "inventory/inventory.json",
    "inventory/scan-cache.json",
)


def read_json(path):
    return json.loads(path.read_bytes())


def output_digest(path, name, source):
    data = read_json(path)
    if name == "inventory/scan-cache.json":
        if data["scan"]["root"] != str(source):
            raise ValueError("scan-cache root does not match the source checkout")
        data["scan"]["root"] = "."
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def binary_digest(path):
    with path.open("rb") as binary:
        digest = hashlib.sha256()
        for block in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def check_corpus(source, corpus):
    def git(*args):
        command = ["git", "-C", str(source), *args]
        return subprocess.check_output(command, text=True).strip()

    if Path(git("rev-parse", "--show-toplevel")).resolve() != source:
        raise ValueError("--source must be the root of the Juice Shop checkout")
    commit, tree = git("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
    if (commit, tree) != (corpus["commit"], corpus["tree"]):
        raise ValueError(f"expected Juice Shop {corpus['commit']}, found {commit}")
    if git("status", "--porcelain=v1", "--untracked-files=all", "--ignored"):
        raise ValueError("Juice Shop checkout must be clean, including ignored files")


def run_sample(command, workers, is_inventory, env, output, source, expected, save_reference):
    with tempfile.TemporaryDirectory(dir=output) as directory:
        work = Path(directory)
        if is_inventory:
            command = [*command, "--output", str(work / "inventory")]
        stdout_path = work / ("inventory-command.json" if is_inventory else SCAN_OUTPUT)
        profile_path = work / "profile.json"
        try:
            with stdout_path.open("wb") as stdout, profile_path.open("wb") as stderr:
                start = time.perf_counter_ns()
                pid = os.posix_spawn(command[0], command, env, file_actions=[
                    (os.POSIX_SPAWN_DUP2, stdout.fileno(), 1),
                    (os.POSIX_SPAWN_DUP2, stderr.fileno(), 2),
                ])
                _, status, usage = os.wait4(pid, 0)
                wall_ns = time.perf_counter_ns() - start
            if status:
                raise ValueError(f"Mehscan exited with status {os.waitstatus_to_exitcode(status)}")

            profile = read_json(profile_path)
            scan_profile = profile["scan"] if is_inventory else profile
            if scan_profile["worker_count"] != workers:
                raise ValueError(f"expected {workers} workers, got {scan_profile['worker_count']}")
            if scan_profile["file_analysis"]["files"] != expected["attempted_files"]:
                raise ValueError("attempted file count differs from the reference")

            names = INVENTORY_OUTPUTS if is_inventory else (SCAN_OUTPUT,)
            for name in names:
                actual = output_digest(work / name, name, source)
                if actual != expected["output_sha256"][name]:
                    raise ValueError(f"output differs from the reference for {name} (SHA-256 {actual})")
            if is_inventory and read_json(stdout_path)["review_count"] != expected["review_count"]:
                raise ValueError("inventory CLI review count differs from the reference")
        except (OSError, ValueError, KeyError, TypeError) as error:
            failure = output / "failure"
            shutil.copytree(work, failure)
            raise ValueError(f"{error}. Sample output saved to {failure}") from error

        if save_reference:
            for name in names:
                path = output / "reference" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(work / name, path)
    return {"wall_ns": wall_ns, "peak_rss_kib": usage.ru_maxrss, "profile": profile}


def summarize(samples):
    return {
        name: {
            metric: {
                "median": statistics.median(sample[metric] for sample in results),
                "min": min(sample[metric] for sample in results),
                "max": max(sample[metric] for sample in results),
            }
            for metric in ("wall_ns", "peak_rss_kib")
        }
        for name, results in samples.items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner", type=Path, required=True, help="Mehscan executable")
    parser.add_argument("--source", type=Path, required=True, help="clean pinned Juice Shop checkout")
    parser.add_argument("--output", type=Path, required=True, help="new directory outside the source checkout")
    parser.add_argument("--samples", type=int, default=5, help="measured fresh processes per workload (default: 5)")
    parser.add_argument("--candidate", action="store_true", help="allow a different binary and check the same outputs")
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64":
        parser.error("this baseline requires Linux x86-64")
    if args.samples < 1:
        parser.error("--samples must be positive")

    scanner, source, output = (path.resolve() for path in (args.scanner, args.source, args.output))
    if output.is_relative_to(source):
        parser.error("--output must be outside the source checkout")
    cpus = sorted(os.sched_getaffinity(0))[:4]
    if len(cpus) != 4:
        parser.error("this baseline requires four available CPUs")
    os.sched_setaffinity(0, cpus)
    env = {key: value for key, value in os.environ.items() if not key.startswith("MEHSCAN_")}

    try:
        baseline = read_json(BASELINE)
        check_corpus(source, baseline["corpus"])
        scanner_sha256 = binary_digest(scanner)
        if not args.candidate and scanner_sha256 != baseline["scanner"]["binary_sha256"]:
            raise ValueError("scanner SHA-256 differs from the pinned release. Use --candidate to compare a new build")
        version = subprocess.check_output([str(scanner), "--version"], env=env, text=True).strip()
        output.mkdir(parents=True)

        scan = [str(scanner), "scan", str(source), "--format", "json", "--timings", "--jobs"]
        inventory = [str(scanner), "investigate", "review-inventory", str(source), "--timings", "true",
                     "--repository-key", baseline["repository_key"]]
        workloads = (
            ("raw_scan_1_worker", [*scan, "1"], 1, False),
            ("raw_scan_4_workers", [*scan, "4"], 4, False),
            ("review_inventory_4_workers", inventory, 4, True),
        )
        samples = {name: [] for name, *_ in workloads}
        for round_index in range(args.samples + 1):
            offset = round_index % len(workloads)
            for name, command, workers, is_inventory in workloads[offset:] + workloads[:offset]:
                sample = run_sample(command, workers, is_inventory, env, output, source, baseline["reference"],
                                    save_reference=round_index == 1 and workers == 4)
                if round_index:
                    samples[name].append(sample)
            print(f"Completed sample round {round_index}/{args.samples}" if round_index else "Completed warm-up",
                  flush=True)

        check_corpus(source, baseline["corpus"])
        if binary_digest(scanner) != scanner_sha256:
            raise ValueError("scanner executable changed during the run")
        result = {
            "baseline": baseline,
            "scanner": {"path": str(scanner), "version": version, "sha256": scanner_sha256},
            "source": str(source),
            "candidate": args.candidate,
            "platform": platform.platform(),
            "cpu_affinity": cpus,
            "warmups_per_workload": 1,
            "commands": {name: [*command, "--output", "<fresh directory>"] if is_inventory else command
                         for name, command, _, is_inventory in workloads},
            "summary": summarize(samples),
            "samples": samples,
        }
        report = output / "results.json"
        report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(report)


if __name__ == "__main__":
    main()
