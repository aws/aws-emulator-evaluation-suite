"""list-analyzers-item-agrees-with-get-analyzer."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-analyzers-item-agrees-with-get-analyzer"
GROUP = "representation"
SERVICES = ["accessanalyzer"]


def _listed(aa, name: str, kind: str):
    """The ListAnalyzers(type=kind) entry for ``name`` across every page, or None."""
    for page in aa.get_paginator("list_analyzers").paginate(type=kind):
        for item in page["analyzers"]:
            if item["name"] == name:
                return item
    return None


def _settled_pair(aa, name: str, kind: str, budget_s: float = 120.0):
    """(GetAnalyzer, list entry) once the analyzer is ACTIVE and the two reads match, else raise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = aa.get_analyzer(analyzerName=name)["analyzer"]
        item = _listed(aa, name, kind)
        if got["status"] == "ACTIVE" and item is not None and item == got:
            return got, item
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s GetAnalyzer reads {got!r} but the list entry is {item!r}")
        time.sleep(2)


def _remove(aa, name: str) -> None:
    try:
        aa.delete_analyzer(analyzerName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """A ListAnalyzers entry carries the same fields and values as GetAnalyzer for that analyzer,
    the tags and type it was created with included, and drops out of the list once it is deleted.
    """
    aa = ctx.client("accessanalyzer")
    name = ctx.unique_name("sim2real-aa-listget-")
    sent_tags = {"sim2real": CHECK, "team": "parity"}
    arn = aa.create_analyzer(analyzerName=name, type="ACCOUNT", tags=sent_tags)["arn"]
    ctx.on_cleanup(lambda n=name: _remove(aa, n))
    assert arn.startswith(f"arn:aws:access-analyzer:{ctx.region}:{ctx.account}:analyzer/"), (
        f"arn has an unexpected shape: {arn.split(':')[:3]!r}"
    )
    assert arn.endswith(f"/{name}"), "arn does not end in the analyzer name"

    got, item = _settled_pair(aa, name, "ACCOUNT")
    assert set(item) == set(got), f"key sets differ: list {sorted(item)!r}, get {sorted(got)!r}"
    assert item["arn"] == arn, "list entry arn differs from the CreateAnalyzer arn"
    assert item["type"] == "ACCOUNT", f"type {item['type']!r}"
    assert item["tags"] == sent_tags, f"tags {item['tags']!r}, sent {sent_tags!r}"

    absent = _listed(aa, name, "ACCOUNT_UNUSED_ACCESS")
    assert absent is None, f"ACCOUNT analyzer listed under ACCOUNT_UNUSED_ACCESS: {absent!r}"

    aa.delete_analyzer(analyzerName=name)
    deadline = time.monotonic() + 60.0
    while _listed(aa, name, "ACCOUNT") is not None:
        if time.monotonic() > deadline:
            raise AssertionError("deleted analyzer still listed after 60s")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
