"""update-archive-rule-reused-client-token-applies-new-filter."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-archive-rule-reused-client-token-applies-new-filter"
GROUP = "idempotency"
SERVICES = ["accessanalyzer"]

_FIRST = {"resourceType": {"eq": ["AWS::SQS::Queue"]}}
_SECOND = {"resourceType": {"eq": ["AWS::KMS::Key"]}, "isPublic": {"eq": ["false"]}}
_THIRD = {"resourceType": {"eq": ["AWS::SNS::Topic"]}}


def _await_active(aa, name: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = aa.get_analyzer(analyzerName=name)["analyzer"]["status"]
        if status == "ACTIVE":
            return
        if status != "CREATING" or time.monotonic() > deadline:
            raise AssertionError(f"analyzer did not become ACTIVE; last status {status!r}")
        time.sleep(2)


def _drop(fn, code: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


def _rule(aa, analyzer: str, rule: str) -> dict:
    return aa.get_archive_rule(analyzerName=analyzer, ruleName=rule)["archiveRule"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """UpdateArchiveRule replayed with its clientToken keeps the filter it set, and the same token
    sent with a different filter is not answered from the first call: the new filter is stored.
    """
    aa = ctx.client("accessanalyzer")
    analyzer = ctx.unique_name("sim2real-aa-rultoken-")
    aa.create_analyzer(analyzerName=analyzer, type="ACCOUNT", tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda n=analyzer: aa.delete_analyzer(analyzerName=n), "ResourceNotFoundException"))
    _await_active(aa, analyzer)

    rule = ctx.unique_name("sim2real-rule-")
    aa.create_archive_rule(analyzerName=analyzer, ruleName=rule, filter=_FIRST)
    ctx.on_cleanup(_drop(lambda a=analyzer, r=rule: aa.delete_archive_rule(analyzerName=a, ruleName=r),
                         "ResourceNotFoundException"))
    created = _rule(aa, analyzer, rule)
    assert created["filter"] == _FIRST, f"stored filter {created['filter']!r}, sent {_FIRST!r}"

    token = str(uuid.uuid4())
    aa.update_archive_rule(analyzerName=analyzer, ruleName=rule, filter=_SECOND, clientToken=token)
    updated = _rule(aa, analyzer, rule)
    assert updated["filter"] == _SECOND, f"filter after update {updated['filter']!r}, sent {_SECOND!r}"

    replay = aa.update_archive_rule(analyzerName=analyzer, ruleName=rule, filter=_SECOND, clientToken=token)
    assert replay["ResponseMetadata"]["HTTPStatusCode"] == 200, replay["ResponseMetadata"]
    replayed = _rule(aa, analyzer, rule)
    assert replayed["filter"] == _SECOND, f"replay changed the filter to {replayed['filter']!r}"

    reused = aa.update_archive_rule(analyzerName=analyzer, ruleName=rule, filter=_THIRD, clientToken=token)
    assert reused["ResponseMetadata"]["HTTPStatusCode"] == 200, reused["ResponseMetadata"]
    after_reuse = _rule(aa, analyzer, rule)
    assert after_reuse["filter"] == _THIRD, (
        f"same token with a new filter left {after_reuse['filter']!r}; expected {_THIRD!r}"
    )
    assert after_reuse["createdAt"] == created["createdAt"], (
        f"createdAt moved from {created['createdAt']!r} to {after_reuse['createdAt']!r}"
    )
    listed = [r for p in aa.get_paginator("list_archive_rules").paginate(analyzerName=analyzer)
              for r in p["archiveRules"] if r["ruleName"] == rule]
    assert [r["filter"] for r in listed] == [_THIRD], f"ListArchiveRules shows {listed!r} for the rule"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
