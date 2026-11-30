"""create-stream-with-fifty-one-tags-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stream-with-fifty-one-tags-rejected"
GROUP = "tagging"
SERVICES = ["kinesis"]

_LIMIT = 50


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _settled(fn):
    """``fn()``, retried with backoff while a stream just reported ACTIVE is not yet found by it."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(min(0.5 * 2**attempt, 4.0))
    raise AssertionError("unreachable: the last attempt either returns or raises")


def _drop_stream(kinesis, name):
    """Delete the stream unless it never existed, then wait until it cannot be described."""
    try:
        kinesis.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _tag_set(count):
    labels = {f"label-{i:02d}": f"value-{i:02d}" for i in range(count - 1)}
    labels["sim2real"] = CHECK
    return labels


def _all_tags(kinesis, name):
    found = {}
    start = None
    while True:
        args = {"StreamName": name, "Limit": 10}
        if start:
            args["ExclusiveStartTagKey"] = start
        page = kinesis.list_tags_for_stream(**args)
        found.update({t["Key"]: t.get("Value", "") for t in page["Tags"]})
        if not page["HasMoreTags"]:
            return found
        start = page["Tags"][-1]["Key"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateStream accepts at most 50 tags: 51 are refused and no stream is created, while 50 are
    accepted and every one of them is listed back on the new stream.
    """
    kinesis = ctx.client("kinesis")
    over = ctx.unique_name("sim2real-kds-tags-over-")
    ctx.on_cleanup(lambda n=over: _drop_stream(kinesis, n))
    got = _refusal(
        lambda: kinesis.create_stream(
            StreamName=over,
            ShardCount=1,
            StreamModeDetails={"StreamMode": "PROVISIONED"},
            Tags=_tag_set(_LIMIT + 1),
        )
    )
    want = (
        "InvalidArgumentException",
        f"Failed to add tags to resource arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{over} "
        f"under account {ctx.account} because a given resource cannot have more than "
        f"{_LIMIT} tags associated with it.",
    )
    assert got == want, f"CreateStream with {_LIMIT + 1} tags answered {got!r}, expected {want!r}"

    missing = _refusal(lambda: kinesis.describe_stream_summary(StreamName=over))
    missing_want = (
        "ResourceNotFoundException",
        f"Stream {over} under account {ctx.account} not found.",
    )
    assert missing == missing_want, (
        f"after the refused create, describing it answered {missing!r}, expected {missing_want!r}"
    )

    at_limit = ctx.unique_name("sim2real-kds-tags-max-")
    sent = _tag_set(_LIMIT)
    kinesis.create_stream(
        StreamName=at_limit,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags=sent,
    )
    ctx.on_cleanup(lambda n=at_limit: _drop_stream(kinesis, n))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=at_limit, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    listed = _settled(lambda: _all_tags(kinesis, at_limit))
    assert listed == sent, (
        f"the stream created with {_LIMIT} tags lists {len(listed)} tag(s); missing "
        f"{sorted(set(sent) - set(listed))!r}, unexpected {sorted(set(listed) - set(sent))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
