"""list-queues-pages-a-streams-queues-one-at-a-time."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-queues-pages-a-streams-queues-one-at-a-time"
GROUP = "queues"
SERVICES = ["kinesis"]

_STREAM_ARN = re.compile(r"^arn:aws[a-z-]*:kinesis:([a-z0-9-]+):(\d{12}):stream/(\S+)$")
_QUEUE_ARN = re.compile(r"^arn:aws[a-z-]*:kinesis:([a-z0-9-]+):(\d{12}):queue/[0-9a-z]+$")


def _window(ctx, cap_s: float) -> float:
    """The time one wait gets: cap_s, but never so long that cleanup loses its share."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(20.0, min(cap_s, left - 60.0))


def _until(ctx, probe, what: str, cap_s: float = 240.0):
    """Read probe() every 2 s until it is truthy and return it; raise when the window ends."""
    deadline = time.monotonic() + _window(ctx, cap_s)
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"still waiting for {what} when the window closed")
        time.sleep(2)


def _not_found(fn) -> bool:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_queue_and_wait(ctx, kin, arn: str) -> None:
    try:
        kin.delete_queue(QueueARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(ctx, lambda: _not_found(lambda: kin.describe_queue(QueueARN=arn)),
           "the queue to disappear", cap_s=180.0)


def _delete_stream(kin, name: str) -> None:
    try:
        kin.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(fn):
    """(code, message) of the refusal fn() meets; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _pages(kin, stream_arn: str) -> list[list[dict]]:
    """Every page of ListQueues scoped to the stream; later pages send only the token."""
    pages, token = [], None
    for _ in range(10):
        if token:
            args = {"MaxResults": 1, "NextToken": token}
        else:
            args = {"MaxResults": 1, "StreamFilter": [{"StreamARN": stream_arn}]}
        got = kin.list_queues(**args)
        pages.append(got["QueueSummaries"])
        token = got.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListQueues was still paging after 10 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListQueues filtered to one stream pages its two queues one per page, the token alone
    carrying the filter past a queue on another stream; each summary names the stream, and a
    deleted queue leaves the listing.
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-behav-kq-page-")
    kin.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=stream: _delete_stream(kin, n))
    other = ctx.unique_name("sim2real-behav-kq-page-other-")
    kin.create_stream(StreamName=other, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=other: _delete_stream(kin, n))

    def _active_arn(name: str) -> tuple:
        summary = _until(
            ctx,
            lambda: (lambda s: s if s["StreamStatus"] == "ACTIVE" else None)(
                kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]),
            "the stream to become ACTIVE",
        )
        arn = summary["StreamARN"]
        match = _STREAM_ARN.match(arn)
        assert match and match.groups() == (ctx.region, ctx.account, name), (
            f"DescribeStreamSummary returned a stream ARN of unexpected shape: {arn!r}")
        return arn, summary["StreamCreationTimestamp"]

    stream_arn, born = _active_arn(stream)
    other_arn, _ = _active_arn(other)

    def _new_queue(name: str, on_arn: str) -> str:
        arn = kin.create_queue(QueueName=name, StreamConfigurationList=[{"StreamARN": on_arn}],
                               Tags={"sim2real": CHECK})["QueueDescription"]["QueueARN"]
        ctx.on_cleanup(lambda a=arn: _delete_queue_and_wait(ctx, kin, a))
        match = _QUEUE_ARN.match(arn)
        assert match and match.groups() == (ctx.region, ctx.account), (
            f"CreateQueue returned a queue ARN of unexpected shape: {arn!r}")
        return arn

    queues = {}
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real-behav-kq-page-{label}-")
        queues[name] = _new_queue(name, stream_arn)
    outside = _new_queue(ctx.unique_name("sim2real-behav-kq-page-elsewhere-"), other_arn)
    for arn in [*queues.values(), outside]:
        _until(ctx, lambda a=arn: kin.describe_queue(QueueARN=a)["QueueDescription"][
            "QueueStatus"] == "ACTIVE", "every queue to become ACTIVE")

    first = kin.list_queues(MaxResults=1, StreamFilter=[{"StreamARN": stream_arn}])
    assert len(first["QueueSummaries"]) == 1 and first.get("NextToken"), (
        f"the first page of two queues at MaxResults=1 was {first!r}")
    code, message = _refusal(lambda: kin.list_queues(
        MaxResults=1, NextToken=first["NextToken"], StreamFilter=[{"StreamARN": stream_arn}]))
    assert code == "ValidationException", f"a token sent beside the filter answered {code!r}"
    assert message.startswith("NextToken and StreamFilter") and message.endswith(
        "cannot be provided together."), f"a token sent beside the filter said {message!r}"

    pages = _pages(kin, stream_arn)
    assert all(len(p) <= 1 for p in pages), (
        f"MaxResults=1 returned pages of sizes {[len(p) for p in pages]!r}")
    listed = [s for p in pages for s in p]
    assert sorted((s["QueueName"], s["QueueARN"]) for s in listed) == sorted(queues.items()), (
        f"paging the stream's queues listed {[(s['QueueName'], s['QueueARN']) for s in listed]!r}")
    for s in listed:
        assert s["QueueStatus"] == "ACTIVE", f"{s['QueueName']!r} listed as {s['QueueStatus']!r}"
        assert s["Streams"] == [{"StreamARN": stream_arn, "StreamCreationTimestamp": born}], (
            f"{s['QueueName']!r} names its stream as {s['Streams']!r}")

    gone_name, kept_name = sorted(queues)
    kin.delete_queue(QueueARN=queues[gone_name])
    _until(ctx, lambda: _not_found(lambda: kin.describe_queue(QueueARN=queues[gone_name])),
           "the deleted queue to stop describing")
    left = _until(
        ctx,
        lambda: (lambda ls: ls if gone_name not in {s["QueueName"] for s in ls} else None)(
            [s for p in _pages(kin, stream_arn) for s in p]),
        "the deleted queue to leave the listing",
    )
    assert [(s["QueueName"], s["QueueARN"]) for s in left] == [(kept_name, queues[kept_name])], (
        f"after deleting one queue the stream lists {[(s['QueueName'], s['QueueARN']) for s in left]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
