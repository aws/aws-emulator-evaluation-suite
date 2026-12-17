"""create-archive-rule-replay-idempotent-changed-filter-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-archive-rule-replay-idempotent-changed-filter-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _until_active(aa, name: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = aa.get_analyzer(analyzerName=name)["analyzer"]["status"]
        if status != "CREATING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"analyzer stayed CREATING for {budget_s:.0f}s")
        time.sleep(2)


def _rules(aa, analyzer: str) -> list[dict]:
    pages = aa.get_paginator("list_archive_rules").paginate(analyzerName=analyzer)
    return [r for page in pages for r in page["archiveRules"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """CreateArchiveRule replayed with its client token and identical input succeeds with no second
    rule, while the same name with a changed filter is refused with ConflictException.
    """
    aa = ctx.client("accessanalyzer")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    analyzer = ctx.unique_name("sim2real-aa-ruletoken-")
    aa.create_analyzer(analyzerName=analyzer, type="ACCOUNT", tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: aa.delete_analyzer(analyzerName=analyzer),
                             "ResourceNotFoundException"))
    status = _until_active(aa, analyzer, max(10.0, min(120.0, left - 60)))
    assert status == "ACTIVE", f"analyzer settled at {status!r}, expected 'ACTIVE'"

    rule = "quiet-vendor-queue"
    token = ctx.unique_name("sim2real-token-")
    original = {"resourceType": {"eq": ["AWS::SQS::Queue"]}, "isPublic": {"eq": ["false"]}}
    aa.create_archive_rule(analyzerName=analyzer, ruleName=rule, filter=original, clientToken=token)
    first = aa.get_archive_rule(analyzerName=analyzer, ruleName=rule)["archiveRule"]
    assert first["filter"] == original, f"the rule was stored with {first['filter']!r}"

    aa.create_archive_rule(analyzerName=analyzer, ruleName=rule, filter=original, clientToken=token)
    after_replay = aa.get_archive_rule(analyzerName=analyzer, ruleName=rule)["archiveRule"]
    assert after_replay["filter"] == original, (
        f"the replay changed the stored filter to {after_replay['filter']!r}, expected {original!r}"
    )
    names = [r["ruleName"] for r in _rules(aa, analyzer)]
    assert names == [rule], f"after the replay the analyzer lists {names!r}, expected one {rule!r}"

    changed = {"resourceType": {"eq": ["AWS::SQS::Queue"]}, "isPublic": {"eq": ["true"]}}
    got = _refusal(lambda: aa.create_archive_rule(
        analyzerName=analyzer, ruleName=rule, filter=changed, clientToken=token))
    assert got == ("ConflictException", "Archive rule with the same name already exists"), (
        f"a changed filter under an existing rule name gave {got!r}"
    )
    kept = aa.get_archive_rule(analyzerName=analyzer, ruleName=rule)["archiveRule"]
    assert kept["filter"] == original, (
        f"the refused create altered the stored filter to {kept['filter']!r}, expected {original!r}"
    )
    names = [r["ruleName"] for r in _rules(aa, analyzer)]
    assert names == [rule], f"after the refusal the analyzer lists {names!r}, expected one {rule!r}"

    aa.create_archive_rule(analyzerName=analyzer, ruleName=rule, filter=original, clientToken=token)
    final = aa.get_archive_rule(analyzerName=analyzer, ruleName=rule)["archiveRule"]
    assert final["filter"] == original, (
        f"the identical call after the refusal left filter {final['filter']!r}, expected {original!r}"
    )
    names = [r["ruleName"] for r in _rules(aa, analyzer)]
    assert names == [rule], f"after the last call the analyzer lists {names!r}, expected one {rule!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
