"""list-stream-sessions-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stream-sessions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["gameliftstreams"]

# A token of plausible shape that no ListStreamSessions call ever returned.
_FORGED_TOKEN = "eyJsYXN0IjoiZm9yZ2VkLWN1cnNvciJ9"
_TRAILING_ID = re.compile(r"\s*\(Internal ID: [0-9a-f-]+\)$")


def _bare(message: str) -> str:
    """The error message without the per-request internal id suffix."""
    return _TRAILING_ID.sub("", message)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], _bare(exc.response["Error"].get("Message", ""))
    raise AssertionError(f"a forged NextToken was accepted; the call returned {got!r}")


def _drop_group(gls, arn):
    try:
        gls.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settled_group(gls, arn, budget_s=900.0):
    """GetStreamGroup once the group leaves its ACTIVATING state."""
    deadline = time.monotonic() + budget_s
    while True:
        got = gls.get_stream_group(Identifier=arn)
        if got["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"stream group still {got['Status']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStreamSessions refuses a NextToken it never issued with a ValidationException, while
    the same request without a token lists the new stream group's empty session set.
    """
    gls = ctx.client("gameliftstreams")

    created = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-sess-token-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[
            {"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 0}
        ],
        Tags={"sim2real": CHECK},
    )
    group_arn = created["Arn"]
    ctx.on_cleanup(lambda arn=group_arn: _drop_group(gls, arn))
    assert re.fullmatch(r"sg-[A-Za-z0-9]+", created["Id"]), "the new group's Id is not an sg- id"
    group_shape = re.compile(
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":streamgroup/{re.escape(created['Id'])}"
    )
    assert group_shape.fullmatch(group_arn), (
        "the new group's Arn does not name streamgroup/<Id> in this Region and account"
    )
    settled = _settled_group(gls, group_arn)
    assert settled["Status"] == "ACTIVE", (
        f"stream group ended {settled['Status']!r} ({settled.get('StatusReason')!r}), not ACTIVE"
    )

    control = gls.list_stream_sessions(Identifier=group_arn, MaxResults=1)
    assert control["Items"] == [], f"a new stream group listed sessions: {control['Items']!r}"
    assert "NextToken" not in control, (
        f"an empty session list still returned a NextToken: {control.get('NextToken')!r}"
    )

    code, message = _refusal(
        lambda: gls.list_stream_sessions(
            Identifier=group_arn, MaxResults=1, NextToken=_FORGED_TOKEN
        )
    )
    expected = (
        "ValidationException",
        "'NextToken' pagination value does not match a previously returned value"
        " from the same operation",
    )
    assert (code, message) == expected, (
        f"a forged NextToken gave {(code, message)!r}"
    )

    again = gls.list_stream_sessions(Identifier=group_arn, MaxResults=1)
    assert again["Items"] == [] and "NextToken" not in again, (
        f"the tokenless request no longer answers an empty page after the refusal: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
