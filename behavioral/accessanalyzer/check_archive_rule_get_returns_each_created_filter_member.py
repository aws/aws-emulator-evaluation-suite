"""archive-rule-get-returns-each-created-filter-member."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archive-rule-get-returns-each-created-filter-member"
GROUP = "archive-rules"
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


def _wait_active(aa, name: str, budget_s: float) -> str:
    """Poll GetAnalyzer until the analyzer leaves CREATING; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = aa.get_analyzer(analyzerName=name)["analyzer"]["status"]
        if status != "CREATING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"analyzer still CREATING after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """An archive rule's name and every criterion of its filter, across eq, neq and contains with
    several values, read back unchanged through both GetArchiveRule and ListArchiveRules.
    """
    aa = ctx.client("accessanalyzer")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    analyzer = ctx.unique_name("sim2real-aa-rulemembers-")
    aa.create_analyzer(analyzerName=analyzer, type="ACCOUNT", tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: aa.delete_analyzer(analyzerName=analyzer),
                             "ResourceNotFoundException"))
    status = _wait_active(aa, analyzer, max(10.0, min(120.0, left - 60)))
    assert status == "ACTIVE", f"analyzer settled at {status!r}, expected 'ACTIVE'"

    rule = "keep-known-shares"
    criteria = {
        "resourceType": {"eq": ["AWS::SQS::Queue", "AWS::KMS::Key", "AWS::S3::Bucket"]},
        "principal.AWS": {"neq": ["111122223333", "444455556666"]},
        "resource": {"contains": ["sim2real-shared"]},
    }
    aa.create_archive_rule(analyzerName=analyzer, ruleName=rule, filter=criteria)

    got = aa.get_archive_rule(analyzerName=analyzer, ruleName=rule)["archiveRule"]
    assert got["ruleName"] == rule, f"GetArchiveRule named the rule {got['ruleName']!r}, sent {rule!r}"
    assert set(got["filter"]) == set(criteria), (
        f"filter keys read back as {sorted(got['filter'])!r}, created with {sorted(criteria)!r}"
    )
    for key, criterion in criteria.items():
        stored = got["filter"][key]
        for op, values in criterion.items():
            assert sorted(stored.get(op, [])) == sorted(values), (
                f"criterion {key!r} operator {op!r} read back as {stored.get(op)!r}, sent {values!r}"
            )
        extra = set(stored) - set(criterion)
        assert not extra, f"criterion {key!r} gained operators {sorted(extra)!r} it was not given"
    assert got["updatedAt"] >= got["createdAt"], (
        f"updatedAt {got['updatedAt']!r} precedes createdAt {got['createdAt']!r}"
    )

    listed = {}
    for page in aa.get_paginator("list_archive_rules").paginate(analyzerName=analyzer):
        for summary in page["archiveRules"]:
            listed[summary["ruleName"]] = summary
    assert set(listed) == {rule}, f"the analyzer lists rules {sorted(listed)!r}, expected only {rule!r}"
    assert listed[rule]["filter"] == got["filter"], (
        f"ListArchiveRules filter {listed[rule]['filter']!r} differs from GetArchiveRule's "
        f"{got['filter']!r}"
    )
    assert listed[rule]["createdAt"] == got["createdAt"], (
        f"ListArchiveRules createdAt {listed[rule]['createdAt']!r} differs from "
        f"GetArchiveRule's {got['createdAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
