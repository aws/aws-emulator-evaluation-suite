"""describe-log-streams-name-order-token-under-event-time-order-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-log-streams-name-order-token-under-event-time-order-rejected"
GROUP = "pagination"
SERVICES = ["logs"]

_OTHER_ORDER_TOKEN = (
    "InvalidParameterException",
    "Pagination token in request is invalid. Only token from previous list call or null is valid.",
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` is refused with; an accepted call raises with what it returned."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _streams(page) -> list:
    return [s["logStreamName"] for s in page["logStreams"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DescribeLogStreams nextToken from a name-ordered listing is refused when the next call
    orders by LastEventTime, and it still continues the name-ordered listing it came from.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-dls-ord-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"
    ))
    names = ["lane-1", "lane-2", "lane-3"]
    for name in names:
        logs.create_log_stream(logGroupName=group, logStreamName=name)

    def listing(order, token=None):
        args = {"logGroupName": group, "orderBy": order, "limit": 1}
        if token is not None:
            args["nextToken"] = token
        return logs.describe_log_streams(**args)

    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 30.0))
    while True:
        head = listing("LogStreamName")
        token = head.get("nextToken")
        if _streams(head) == names[:1] and token:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the name-ordered first page never listed {names[:1]!r} with a token; "
                f"last page {_streams(head)!r}"
            )
        time.sleep(1)
    assert isinstance(token, str) and token, "the issued nextToken should be a non-empty string"

    by_time = listing("LastEventTime")
    assert len(_streams(by_time)) == 1 and _streams(by_time)[0] in names, (
        f"a fresh LastEventTime listing should name one of this group's streams, got {_streams(by_time)!r}"
    )

    got = _refused_with(lambda: listing("LastEventTime", token))
    assert got == _OTHER_ORDER_TOKEN, (
        f"a name-order token sent with orderBy=LastEventTime was answered {got!r}, "
        f"expected {_OTHER_ORDER_TOKEN!r}"
    )

    resumed = listing("LogStreamName", token)
    assert _streams(resumed) == names[1:2], (
        f"the issued token continued the name-ordered listing with {_streams(resumed)!r}, "
        f"expected {names[1:2]!r}"
    )
    assert resumed.get("nextToken"), "a third stream remains, so the second page should carry a token"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
