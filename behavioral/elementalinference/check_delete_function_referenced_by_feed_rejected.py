"""delete-function-referenced-by-feed-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-function-referenced-by-feed-rejected"
GROUP = "function-references"
SERVICES = ["elementalinference"]

_ID = re.compile(r"^[a-z0-9]{19}$")
_TAGS = {"sim2real": "delete-function-referenced-by-feed-rejected"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait_for(read, done, what, ctx, floor_s=120.0):
    """Re-read until ``done(value)`` holds, within the runner's time left; raises naming the last value."""
    left = ctx.time_left()
    budget = floor_s if left is None else max(30.0, min(floor_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _read_outcome(ei, function_id):
    """GetFunction's refusal as (code, message), or ("readable", status) while it still reads."""
    try:
        found = ei.get_function(id=function_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return "readable", found["status"]


def _drop(fn, *gone_codes):
    """A cleanup that runs ``fn`` and treats only the resource's not-found codes as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _drop_function_after_feed(ei, function_id, ctx):
    """Delete the function once no feed output references it any more."""
    try:
        state = ei.get_function(id=function_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state["status"] == "REFERENCED":
        _wait_for(lambda: ei.get_function(id=function_id), lambda f: f["status"] == "AVAILABLE",
                  "the function to be released by its feed", ctx)
    _drop(lambda: ei.delete_function(id=function_id), "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteFunction is refused with ConflictException while a feed's disabled function output
    references the function, which stays REFERENCED; once the feed is gone the same delete succeeds.
    """
    ei = ctx.client("elementalinference")

    created = ei.create_function(
        name=ctx.unique_name("sim2real-behav-eifn-"),
        target={"passthrough": {}},
        requestExpression='{"tick": 1}',
        tags=_TAGS,
    )
    function_id = created["id"]
    ctx.on_cleanup(lambda fid=function_id: _drop_function_after_feed(ei, fid, ctx))
    assert _ID.match(function_id), f"function id {function_id!r} is not 19 lowercase alphanumerics"
    assert re.match(
        rf"^arn:aws[a-z-]*:elemental-inference:{re.escape(ctx.region)}:{ctx.account}:function/{function_id}$",
        created["arn"],
    ), f"function ARN has an unexpected form: {created['arn']!r}"
    assert created["status"] in ("CREATING", "AVAILABLE"), (
        f"CreateFunction returned status {created['status']!r}"
    )
    assert created.get("contextTypes") == [], (
        f"an expression reading no media should derive no context, got {created.get('contextTypes')!r}"
    )

    ready = _wait_for(lambda: ei.get_function(id=function_id),
                      lambda f: f["status"] == "AVAILABLE", "the new function to be AVAILABLE", ctx)
    assert ready["references"] == [], f"an unused function lists references {ready['references']!r}"

    feed = ei.create_feed(
        name=ctx.unique_name("sim2real-behav-eifeed-"),
        outputs=[{
            "name": "tick-output",
            "status": "DISABLED",
            "outputConfig": {"function": {
                "functionArn": created["arn"],
                "trigger": {"fixedInterval": {"intervalSeconds": 30}},
            }},
        }],
        tags=_TAGS,
    )
    feed_id = feed["id"]
    ctx.on_cleanup(_drop(lambda fid=feed_id: ei.delete_feed(id=fid), "ResourceNotFoundException"))
    assert _ID.match(feed_id), f"feed id {feed_id!r} is not 19 lowercase alphanumerics"

    held = _wait_for(lambda: ei.get_function(id=function_id),
                     lambda f: f["status"] == "REFERENCED", "the function to become REFERENCED", ctx)
    assert held["references"] == [feed_id], (
        f"the function should list exactly its feed as a reference, got {held['references']!r}"
    )

    refused = _refusal(lambda: ei.delete_function(id=function_id))
    referencing = len(held["references"])
    assert refused == (
        "ConflictException",
        f"Cannot delete function because it is referenced by {referencing} feed(s). Remove the "
        "function output from those feeds, or delete the feeds, then try again. A disabled output "
        "still references the function. GetFunction lists the feeds in references.",
    ), f"DeleteFunction refusal was {refused!r}"

    after = ei.get_function(id=function_id)
    assert (after["status"], after["references"]) == ("REFERENCED", [feed_id]), (
        f"the refused delete changed the function: status {after['status']!r}, "
        f"references {after['references']!r}"
    )

    ei.delete_feed(id=feed_id)
    released = _wait_for(lambda: ei.get_function(id=function_id),
                         lambda f: f["status"] == "AVAILABLE",
                         "the function to be AVAILABLE once its feed is deleted", ctx)
    assert released["references"] == [], (
        f"a deleted feed still holds the function: {released['references']!r}"
    )

    deleted = ei.delete_function(id=function_id)
    assert (deleted["id"], deleted["status"]) == (function_id, "DELETING"), (
        f"DeleteFunction answered id-match {deleted['id'] == function_id}, status {deleted['status']!r}"
    )
    gone = _wait_for(lambda: _read_outcome(ei, function_id), lambda r: r[0] != "readable",
                     "the deleted function to read as not found", ctx)
    assert gone == ("ResourceNotFoundException", "Resource not found"), (
        f"a deleted function read back as {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
