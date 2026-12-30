#!/usr/bin/env python3
"""Fail closed on missing, misrouted, duplicated or non-passing storage evidence."""
import collections
import json
import pathlib
import shutil
import sys
import xml.etree.ElementTree as ET

MANIFEST = pathlib.Path(__file__).with_name("storage-shards.json")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_report(path, expected, general):
    tree = ET.parse(path)
    results = tree.findall(".//{*}UnitTestResult")
    summaries = tree.findall(".//{*}Counters")
    require(len(summaries) == 1, f"{path.name}: expected exactly one TRX counters summary")
    counters = summaries[0].attrib
    names = [result.get("testName") for result in results]
    require(all(names) and len(names) == len(set(names)), f"{path.name}: missing or duplicate test name")
    passed = {result.get("testName") for result in results if result.get("outcome") == "Passed"}
    skipped = {result.get("testName") for result in results if result.get("outcome") == "NotExecuted"}
    require(passed and len(passed) + len(skipped) == len(results), f"{path.name}: empty or failed/incomplete test result")
    require(len(passed) == int(counters["passed"]) == int(counters["executed"])
            and len(results) == int(counters["total"]), f"{path.name}: TRX counts do not match test results")
    for field in ("failed", "error", "timeout", "aborted", "notExecuted", "inconclusive"):
        require(counters.get(field) == "0", f"{path.name}: nonzero {field} counter")
    expected_passed = set(expected["passed"])
    # The broad run intentionally excludes optional PG/Seaweed fixtures;
    # targeted runs below must execute their exact methods. New general tests
    # may pass, but no previously passing test may silently disappear or skip.
    if general:
        require(expected_passed <= passed, f"{path.name}: missing previously passing tests {expected_passed - passed}")
        require(skipped <= set(expected["allowed_skipped"]), f"{path.name}: unexpected skips {skipped - set(expected['allowed_skipped'])}")
    else:
        require(not skipped and passed == expected_passed,
                f"{path.name}: missing {expected_passed - passed}; unexpected {passed - expected_passed}; skipped {skipped}")
    print(f"STORAGE_REPORT {path.name} PASSED={len(passed)} OPTIONAL_SKIPS={len(skipped)}")


def main():
    require(len(sys.argv) == 3, "Expected SHARD_ARTIFACT_DIRECTORY COMBINED_DIRECTORY")
    source, target = map(pathlib.Path, sys.argv[1:])
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    require(set(manifest) == {"general", "sequential-a", "sequential-b", "multi"}, "Invalid storage shard inventory")
    expected_files = [name for reports in manifest.values() for name in reports]
    require(len(expected_files) == len(set(expected_files)) == 34, "Expected 34 unique storage reports")
    expected_shards = {f"storage-test-results-shard-{shard}" for shard in manifest}
    require({path.name for path in source.iterdir()} == expected_shards, "Missing or unexpected shard artifacts")
    files = []
    for shard, reports in manifest.items():
        directory = source / f"storage-test-results-shard-{shard}"
        require(directory.is_dir() and {path.name for path in directory.iterdir()} == set(reports),
                f"Shard {shard}: missing/unexpected report")
        for name, expected in reports.items():
            path = directory / name
            require(path.is_file() and not path.is_symlink(), f"Shard {shard}: invalid report {name}")
            verify_report(path, expected, general=name == "storage.trx")
            files.append(path)
    target.mkdir(parents=True, exist_ok=True)
    require(not any(target.iterdir()), "Combined report destination must be empty")
    for path in files:
        shutil.copy2(path, target / path.name)
    print("STORAGE_ALL_SHARDS EXACT_REPORTS=34 EXECUTION_VERIFIED")


if __name__ == "__main__":
    main()
