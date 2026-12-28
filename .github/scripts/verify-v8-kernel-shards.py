#!/usr/bin/env python3
"""Keep the exact native test inventory fail-closed across the four CI runners."""
import collections
import pathlib
import sys
import xml.etree.ElementTree as ET

MANIFEST = pathlib.Path(__file__).with_name("v8-kernel-shards.tsv")
SHARDS = ("1", "2", "3", "4")
PREFIX = "CistaNAS.Tests.V8NamedSequentialOwnerReopenHttpsTests."


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inventory():
    groups = {shard: [] for shard in SHARDS}
    for row in MANIFEST.read_text(encoding="utf-8").splitlines():
        shard, name = row.split("\t")
        require(shard in groups and name.startswith(PREFIX), "Invalid manifest row")
        require(name[len(PREFIX):].isidentifier(), "Invalid test method")
        groups[shard].append(name)
    all_names = [name for group in groups.values() for name in group]
    require(all(groups.values()), "Empty shard")
    require(len(all_names) == len(set(all_names)) == 40, "Expected 40 unique native tests")
    return groups


def verify(shard, path, groups):
    require(shard in groups, "Unknown shard")
    # Results can contain hundreds of MB of captured server output. Process
    # each completed test separately rather than retaining the entire TRX.
    outcomes = []
    summaries = []
    for _, element in ET.iterparse(path, events=("end",)):
        tag = element.tag.rsplit("}", 1)[-1]
        if tag == "UnitTestResult":
            outcomes.append((element.get("testName"), element.get("outcome")))
            element.clear()
        elif tag == "Counters":
            summaries.append(dict(element.attrib))
    expected = collections.Counter(groups[shard])
    actual = collections.Counter(name for name, _ in outcomes)
    require(actual == expected, f"Shard {shard}: missing {expected - actual}; unexpected {actual - expected}")
    failures = [(name, outcome) for name, outcome in outcomes if outcome != "Passed"]
    require(not failures, f"Shard {shard}: non-passing tests {failures}")
    require(len(summaries) == 1, f"Shard {shard}: expected one TRX counter summary")
    for field in ("total", "executed", "passed"):
        require(summaries[0].get(field) == str(len(expected)), f"Shard {shard}: incorrect {field} count")
    for field in ("failed", "error", "timeout", "aborted", "notExecuted", "inconclusive"):
        require(summaries[0].get(field) == "0", f"Shard {shard}: nonzero {field} count")
    print(f"V8_KERNEL_SHARD {shard} EXACT_PASSED={len(outcomes)}")
    return actual


def main():
    groups = inventory()
    command, *args = sys.argv[1:]
    if command == "filter" and len(args) == 1 and args[0] in groups:
        print("|".join("FullyQualifiedName=" + name for name in groups[args[0]]))
    elif command == "shard" and len(args) == 2:
        verify(args[0], pathlib.Path(args[1]), groups)
    elif command == "aggregate" and len(args) == 1:
        root = pathlib.Path(args[0])
        expected = {f"v8-sequential-kernel-results-{shard}" for shard in SHARDS}
        require({path.name for path in root.iterdir()} == expected, "Missing or unexpected shard artifacts")
        all_names = collections.Counter()
        for shard in SHARDS:
            report = root / f"v8-sequential-kernel-results-{shard}" / "v8-sequential-kernel.trx"
            all_names.update(verify(shard, report, groups))
        require(len(all_names) == sum(all_names.values()) == 40, "Aggregate inventory is not 40 unique tests")
        print("V8_KERNEL_ALL_SHARDS EXACT_PASSED=40")
    else:
        raise ValueError("Expected filter SHARD, shard SHARD TRX, or aggregate DIRECTORY")


if __name__ == "__main__":
    main()
