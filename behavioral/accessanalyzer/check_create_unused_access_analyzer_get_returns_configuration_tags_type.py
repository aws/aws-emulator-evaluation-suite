"""create-unused-access-analyzer-get-returns-configuration-tags-type."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-unused-access-analyzer-get-returns-configuration-tags-type"
GROUP = "analyzers"
SERVICES = ["accessanalyzer"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(aa, name: str, budget_s: float) -> dict:
    """GetAnalyzer's analyzer once its status is no longer CREATING."""
    deadline = time.monotonic() + budget_s
    while True:
        found = aa.get_analyzer(analyzerName=name)["analyzer"]
        if found["status"] != "CREATING":
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"analyzer remained CREATING beyond {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """An unused-access analyzer created with a type, an unusedAccessAge, a tag exclusion rule and
    tags reads back each of them as given through GetAnalyzer and a type-filtered ListAnalyzers.
    """
    aa = ctx.client("accessanalyzer")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    name = ctx.unique_name("sim2real-aa-unusedmembers-")
    age = 45
    exclusion = {"resourceTags": [{"sim2real-skip-review": "yes"}]}
    sent_tags = {"sim2real": CHECK, "purpose": "stale-role-review"}
    arn = aa.create_analyzer(
        analyzerName=name,
        type="ACCOUNT_UNUSED_ACCESS",
        configuration={"unusedAccess": {"unusedAccessAge": age,
                                        "analysisRule": {"exclusions": [exclusion]}}},
        tags=sent_tags,
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: aa.delete_analyzer(analyzerName=name),
                             "ResourceNotFoundException"))
    assert arn.split(":")[4] == ctx.account and arn.endswith(f":analyzer/{name}"), (
        f"CreateAnalyzer returned an ARN of unexpected shape ending {arn.rsplit('/', 1)[-1]!r}"
    )

    got = _settled(aa, name, max(10.0, min(180.0, left - 60)))
    assert got["status"] == "ACTIVE", f"analyzer settled at {got['status']!r}, expected 'ACTIVE'"
    assert got["arn"] == arn, "GetAnalyzer returned a different ARN than CreateAnalyzer"
    assert got["type"] == "ACCOUNT_UNUSED_ACCESS", f"type read back as {got['type']!r}"
    unused = got.get("configuration", {}).get("unusedAccess")
    assert unused is not None, f"configuration read back as {got.get('configuration')!r}"
    assert unused.get("unusedAccessAge") == age, (
        f"unusedAccessAge read back as {unused.get('unusedAccessAge')!r}, sent {age}"
    )
    exclusions = unused.get("analysisRule", {}).get("exclusions")
    assert isinstance(exclusions, list) and len(exclusions) == 1, (
        f"exclusions read back as {exclusions!r}, sent one"
    )
    assert exclusions[0].get("resourceTags") == exclusion["resourceTags"], (
        f"exclusion resourceTags read back as {exclusions[0].get('resourceTags')!r}"
    )
    assert not exclusions[0].get("accountIds"), (
        f"an exclusion sent without accountIds read back with {exclusions[0].get('accountIds')!r}"
    )
    assert got.get("tags") == sent_tags, f"tags read back as {got.get('tags')!r}, sent {sent_tags!r}"

    listed = {}
    for page in aa.get_paginator("list_analyzers").paginate(type="ACCOUNT_UNUSED_ACCESS"):
        for summary in page["analyzers"]:
            listed[summary["name"]] = summary
    assert name in listed, "the analyzer is missing from ListAnalyzers filtered to its type"
    mine = listed[name]
    assert mine["type"] == "ACCOUNT_UNUSED_ACCESS", f"listed type is {mine['type']!r}"
    assert mine.get("tags") == sent_tags, f"listed tags are {mine.get('tags')!r}, sent {sent_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
