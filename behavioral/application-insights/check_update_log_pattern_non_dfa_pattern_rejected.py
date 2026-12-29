"""update-log-pattern-non-dfa-pattern-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-log-pattern-non-dfa-pattern-rejected"
GROUP = "log-patterns"
SERVICES = ["application-insights"]

_SET = "sim2real-set"
_NAME = "sim2real-pattern"
_ORIGINAL = "ERROR.*"
_RANK = 400


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a failed delete raises unless it is a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_application(ai, group: str) -> None:
    """Delete the application and wait until it no longer describes, so its group can go."""
    try:
        ai.delete_application(ResourceGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            ai.describe_application(ResourceGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application for {group!r} still described 40 s after its delete")


def _stored(ai, group: str) -> tuple[str, int]:
    pattern = ai.describe_log_pattern(
        ResourceGroupName=group, PatternSetName=_SET, PatternName=_NAME
    )["LogPattern"]
    return pattern["Pattern"], pattern["Rank"]


def _until(read, want, what: str):
    """Poll ``read()`` until it equals ``want``: a write may take a moment to read back."""
    deadline = time.monotonic() + 30
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} read {got!r}, expected {want!r}")
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateLogPattern refuses a backreference or a lookahead (not DFA compatible) with a
    ValidationException and keeps the stored pattern; a plain capture group is accepted.

    Reference: https://docs.aws.amazon.com/cloudwatch/latest/APIReference/API_UpdateLogPattern.html
    """
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    group = ctx.unique_name("sim2real-ai-dfa-")

    rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["member"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda g=group: rg.delete_group(GroupName=g), "NotFoundException"))

    ai.create_application(
        ResourceGroupName=group, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda g=group: _drop_application(ai, g))

    ai.create_log_pattern(
        ResourceGroupName=group,
        PatternSetName=_SET,
        PatternName=_NAME,
        Pattern=_ORIGINAL,
        Rank=_RANK,
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=group: ai.delete_log_pattern(
                ResourceGroupName=g, PatternSetName=_SET, PatternName=_NAME
            ),
            "ResourceNotFoundException",
        )
    )
    _until(lambda: _stored(ai, group), (_ORIGINAL, _RANK), "the created pattern")

    for refused in ("(ERR)OR \\1", "ERROR(?=timeout)"):
        got = _refusal(
            lambda p=refused: ai.update_log_pattern(
                ResourceGroupName=group,
                PatternSetName=_SET,
                PatternName=_NAME,
                Pattern=p,
                Rank=_RANK,
            )
        )
        assert got == (
            "ValidationException",
            f'Pattern "{refused}" is not a supported regex pattern',
        ), (
            f"updating to the non-DFA pattern {refused!r} answered {got!r}"
        )
        after = _stored(ai, group)
        assert after == (_ORIGINAL, _RANK), (
            f"a refused update to {refused!r} still changed the stored pattern to {after!r}"
        )

    accepted = "(ERR)OR [0-9]+"
    updated = ai.update_log_pattern(
        ResourceGroupName=group,
        PatternSetName=_SET,
        PatternName=_NAME,
        Pattern=accepted,
        Rank=_RANK,
    )["LogPattern"]
    assert updated["Pattern"] == accepted, f"the accepted update echoed {updated!r}"
    _until(lambda: _stored(ai, group), (accepted, _RANK), "after the DFA-compatible update, the pattern")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
