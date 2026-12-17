"""get-archive-rule-after-delete-rejected-sibling-intact."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-archive-rule-after-delete-rejected-sibling-intact"
GROUP = "state"
SERVICES = ["accessanalyzer"]

_GONE = ("ResourceNotFoundException", "Archive rule not found")


def _code_and_message(fn):
    """(code, message) fn() is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


def _until_active(aa, name: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    status = aa.get_analyzer(analyzerName=name)["analyzer"]["status"]
    while status == "CREATING":
        if time.monotonic() > deadline:
            raise AssertionError(f"analyzer still CREATING after {budget_s}s")
        time.sleep(2)
        status = aa.get_analyzer(analyzerName=name)["analyzer"]["status"]
    assert status == "ACTIVE", f"analyzer settled at {status!r}"


def _refused_read(aa, analyzer: str, rule: str, budget_s: float = 60.0):
    """GetArchiveRule until it is refused; return that refusal's (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            aa.get_archive_rule(analyzerName=analyzer, ruleName=rule)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"GetArchiveRule still reads the rule {budget_s}s after its delete")
        time.sleep(1)


def _rule_names(aa, analyzer: str) -> set:
    return {r["ruleName"] for p in aa.get_paginator("list_archive_rules").paginate(analyzerName=analyzer)
            for r in p["archiveRules"]}


def _undo(fn):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return call


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """After DeleteArchiveRule, GetArchiveRule of that rule is refused with ResourceNotFoundException,
    a repeat delete answers success, and a sibling rule on the same analyzer still reads and lists.
    """
    aa = ctx.client("accessanalyzer")
    analyzer = ctx.unique_name("sim2real-aa-rulegone-")
    aa.create_analyzer(analyzerName=analyzer, type="ACCOUNT", tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda a=analyzer: aa.delete_analyzer(analyzerName=a)))
    _until_active(aa, analyzer)

    doomed = ctx.unique_name("sim2real-doomed-")
    kept = ctx.unique_name("sim2real-kept-")
    doomed_filter = {"resourceType": {"eq": ["AWS::Lambda::Function"]}}
    kept_filter = {"principal.AWS": {"eq": ["111122223333"]}}
    aa.create_archive_rule(analyzerName=analyzer, ruleName=doomed, filter=doomed_filter)
    ctx.on_cleanup(_undo(lambda a=analyzer, r=doomed: aa.delete_archive_rule(analyzerName=a, ruleName=r)))
    aa.create_archive_rule(analyzerName=analyzer, ruleName=kept, filter=kept_filter)
    ctx.on_cleanup(_undo(lambda a=analyzer, r=kept: aa.delete_archive_rule(analyzerName=a, ruleName=r)))

    before = aa.get_archive_rule(analyzerName=analyzer, ruleName=doomed)["archiveRule"]
    assert before["filter"] == doomed_filter, f"rule reads filter {before['filter']!r}"
    names = _rule_names(aa, analyzer)
    assert {doomed, kept} <= names, f"ListArchiveRules is missing a created rule: {sorted(names)!r}"

    aa.delete_archive_rule(analyzerName=analyzer, ruleName=doomed)

    got = _refused_read(aa, analyzer, doomed)
    assert got == _GONE, f"GetArchiveRule on the deleted rule answered {got!r}, expected {_GONE!r}"
    # DeleteArchiveRule is idempotent: a repeat delete of the gone rule answers 200 and changes nothing.
    again = aa.delete_archive_rule(analyzerName=analyzer, ruleName=doomed)
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 200, again["ResponseMetadata"]
    still = _code_and_message(lambda: aa.get_archive_rule(analyzerName=analyzer, ruleName=doomed))
    assert still == _GONE, f"GetArchiveRule after the repeat delete answered {still!r}"

    names_after = _rule_names(aa, analyzer)
    assert doomed not in names_after, "deleted rule still in ListArchiveRules"
    assert kept in names_after, f"sibling rule vanished from ListArchiveRules: {sorted(names_after)!r}"
    sibling = aa.get_archive_rule(analyzerName=analyzer, ruleName=kept)["archiveRule"]
    assert sibling["filter"] == kept_filter, f"sibling filter now {sibling['filter']!r}"

    aa.create_archive_rule(analyzerName=analyzer, ruleName=doomed, filter=doomed_filter)
    restored = aa.get_archive_rule(analyzerName=analyzer, ruleName=doomed)["archiveRule"]
    assert restored["filter"] == doomed_filter, f"recreated rule reads {restored['filter']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
