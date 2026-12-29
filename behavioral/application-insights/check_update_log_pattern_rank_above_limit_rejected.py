"""update-log-pattern-rank-above-limit-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-log-pattern-rank-above-limit-rejected"
GROUP = "log-patterns"
SERVICES = ["application-insights"]

_SET = "sim2real-ranks"
_NAME = "timeouts"
_PATTERN = "timed out"
_TOP_RANK = 1_000_000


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


def _rank(ai, group: str) -> int:
    return ai.describe_log_pattern(
        ResourceGroupName=group, PatternSetName=_SET, PatternName=_NAME
    )["LogPattern"]["Rank"]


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
    """UpdateLogPattern accepts Rank 1,000,000, the highest customer rank, and refuses
    1,000,001 with a ValidationException, leaving the stored rank as it was.

    Reference: https://docs.aws.amazon.com/cloudwatch/latest/APIReference/API_UpdateLogPattern.html
    """
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    group = ctx.unique_name("sim2real-ai-rank-")

    rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["in"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda g=group: rg.delete_group(GroupName=g), "NotFoundException"))

    ai.create_application(ResourceGroupName=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda g=group: _drop_application(ai, g))

    ai.create_log_pattern(
        ResourceGroupName=group, PatternSetName=_SET, PatternName=_NAME, Pattern=_PATTERN, Rank=750_000
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=group: ai.delete_log_pattern(
                ResourceGroupName=g, PatternSetName=_SET, PatternName=_NAME
            ),
            "ResourceNotFoundException",
        )
    )

    at_limit = ai.update_log_pattern(
        ResourceGroupName=group, PatternSetName=_SET, PatternName=_NAME, Pattern=_PATTERN,
        Rank=_TOP_RANK,
    )["LogPattern"]
    assert at_limit["Rank"] == _TOP_RANK, f"the update to the top rank echoed {at_limit!r}"
    _until(lambda: _rank(ai, group), _TOP_RANK, f"after the update to {_TOP_RANK} the stored rank")

    got = _refusal(
        lambda: ai.update_log_pattern(
            ResourceGroupName=group, PatternSetName=_SET, PatternName=_NAME, Pattern=_PATTERN,
            Rank=_TOP_RANK + 1,
        )
    )
    assert got == (
        "ValidationException",
        "Rank outside of range 1 - 1,000,000 is reserved for Amazon AWS provided patterns",
    ), f"updating to rank {_TOP_RANK + 1} answered {got!r}"
    after = _rank(ai, group)
    assert after == _TOP_RANK, f"the refused rank update changed the stored rank to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
