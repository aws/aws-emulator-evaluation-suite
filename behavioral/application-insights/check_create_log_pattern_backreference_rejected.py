"""create-log-pattern-backreference-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-log-pattern-backreference-rejected"
GROUP = "log-patterns"
SERVICES = ["application-insights"]

_SET = "sim2real-errors"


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


def _pattern_names(ai, group: str) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        page = ai.list_log_patterns(
            ResourceGroupName=group, PatternSetName=_SET, **({"NextToken": token} if token else {})
        )
        names |= {p["PatternName"] for p in page["LogPatterns"]}
        token = page.get("NextToken")
        if not token:
            return names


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
    """CreateLogPattern refuses a pattern with a backreference with a ValidationException and
    creates nothing; the same name with a backreference-free pattern is then created.

    Reference: https://docs.aws.amazon.com/cloudwatch/latest/APIReference/API_CreateLogPattern.html
    """
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    group = ctx.unique_name("sim2real-ai-backref-")

    rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["yes"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda g=group: rg.delete_group(GroupName=g), "NotFoundException"))

    ai.create_application(ResourceGroupName=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda g=group: _drop_application(ai, g))

    # The set exists through a first pattern, so the refused create is the only change asked for.
    ai.create_log_pattern(
        ResourceGroupName=group, PatternSetName=_SET, PatternName="anchor", Pattern="FATAL", Rank=10
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=group: ai.delete_log_pattern(
                ResourceGroupName=g, PatternSetName=_SET, PatternName="anchor"
            ),
            "ResourceNotFoundException",
        )
    )

    _until(lambda: _pattern_names(ai, group), {"anchor"}, "the set holding the first pattern")

    name = "repeated-word"
    # Registered before the refused call, so an unexpected success is still removed.
    ctx.on_cleanup(
        _teardown(
            lambda g=group: ai.delete_log_pattern(
                ResourceGroupName=g, PatternSetName=_SET, PatternName=name
            ),
            "ResourceNotFoundException",
        )
    )
    refused = "(\\w+) \\1"
    got = _refusal(
        lambda: ai.create_log_pattern(
            ResourceGroupName=group, PatternSetName=_SET, PatternName=name, Pattern=refused, Rank=20
        )
    )
    assert got == ("ValidationException", f'Pattern "{refused}" is not a supported regex pattern'), (
        f"creating a pattern with a backreference answered {got!r}"
    )
    missing = _refusal(
        lambda: ai.describe_log_pattern(ResourceGroupName=group, PatternSetName=_SET, PatternName=name)
    )
    assert missing == (
        "ResourceNotFoundException",
        f"Log Pattern with this PatternSetName {_SET} or PatternName {name} does not exist "
        f"for this resource group {group}.",
    ), f"the refused pattern is readable or answered differently: {missing!r}"
    assert _pattern_names(ai, group) == {"anchor"}, "the refused create added a pattern to the set"

    accepted = "(\\w+) failed"
    created = ai.create_log_pattern(
        ResourceGroupName=group, PatternSetName=_SET, PatternName=name, Pattern=accepted, Rank=20
    )["LogPattern"]
    assert created["Pattern"] == accepted, f"the accepted create echoed {created!r}"
    _until(
        lambda: _pattern_names(ai, group), {"anchor", name}, "after the accepted create, the set"
    )
    read = ai.describe_log_pattern(ResourceGroupName=group, PatternSetName=_SET, PatternName=name)
    assert (read["LogPattern"]["Pattern"], read["LogPattern"]["Rank"]) == (accepted, 20), (
        f"DescribeLogPattern read {read['LogPattern']!r} for the accepted pattern"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
