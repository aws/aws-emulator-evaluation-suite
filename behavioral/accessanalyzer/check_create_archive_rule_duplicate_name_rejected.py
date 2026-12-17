"""create-archive-rule-duplicate-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-archive-rule-duplicate-name-rejected"
GROUP = "state"
SERVICES = ["accessanalyzer"]

_ORIGINAL = {"resourceType": {"eq": ["AWS::SecretsManager::Secret"]}}
_CLASH = {"resourceType": {"eq": ["AWS::ECR::Repository"]}}


def _refused(fn):
    """(code, message) of fn()'s ClientError; an accepted call raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call should have been refused, it returned {result!r}")


def _active(aa, name: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = aa.get_analyzer(analyzerName=name)["analyzer"]["status"]
        if status != "CREATING":
            assert status == "ACTIVE", f"analyzer settled at {status!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"analyzer still CREATING after {budget_s}s")
        time.sleep(2)


def _guarded(fn):
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return go


def _filter_of(aa, analyzer: str, rule: str) -> dict:
    return aa.get_archive_rule(analyzerName=analyzer, ruleName=rule)["archiveRule"]["filter"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """CreateArchiveRule under a name the analyzer already holds is refused with ConflictException
    and leaves the stored filter untouched; once that rule is deleted the same create succeeds.
    """
    aa = ctx.client("accessanalyzer")
    analyzer = ctx.unique_name("sim2real-aa-ruledup-")
    aa.create_analyzer(analyzerName=analyzer, type="ACCOUNT", tags={"sim2real": CHECK})
    ctx.on_cleanup(_guarded(lambda a=analyzer: aa.delete_analyzer(analyzerName=a)))
    _active(aa, analyzer)

    rule = ctx.unique_name("sim2real-dup-")
    other = ctx.unique_name("sim2real-other-")
    aa.create_archive_rule(analyzerName=analyzer, ruleName=rule, filter=_ORIGINAL)
    ctx.on_cleanup(_guarded(lambda a=analyzer, r=rule: aa.delete_archive_rule(analyzerName=a, ruleName=r)))
    aa.create_archive_rule(analyzerName=analyzer, ruleName=other, filter=_CLASH)
    ctx.on_cleanup(_guarded(lambda a=analyzer, r=other: aa.delete_archive_rule(analyzerName=a, ruleName=r)))
    assert _filter_of(aa, analyzer, other) == _CLASH, "a rule under a new name did not store its filter"

    got = _refused(lambda: aa.create_archive_rule(analyzerName=analyzer, ruleName=rule, filter=_CLASH))
    assert got == ("ConflictException", "Archive rule with the same name already exists"), got
    kept = _filter_of(aa, analyzer, rule)
    assert kept == _ORIGINAL, f"refused create rewrote the filter to {kept!r}"

    aa.delete_archive_rule(analyzerName=analyzer, ruleName=rule)
    aa.create_archive_rule(analyzerName=analyzer, ruleName=rule, filter=_CLASH)
    now = _filter_of(aa, analyzer, rule)
    assert now == _CLASH, f"create after delete stored {now!r}, sent {_CLASH!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
