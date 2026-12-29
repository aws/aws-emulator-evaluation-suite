"""filter-log-events-next-token-keeps-the-direction-of-its-first-page."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-next-token-keeps-the-direction-of-its-first-page"
GROUP = "pagination"
SERVICES = ["logs"]

_COUNT = 6
_PAGE = 2


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(logs, window: dict, first_head: bool, later_head: bool | None,
          deadline: float) -> tuple[list[str], int]:
    """Messages of a walk whose first page sets ``first_head`` and whose later pages send their
    nextToken with ``later_head`` (omitted when None), with the number of pages that held events."""
    out: list[str] = []
    pages = 0
    page = logs.filter_log_events(**window, limit=_PAGE, startFromHead=first_head)
    while True:
        events = page["events"]
        assert len(events) <= _PAGE, f"a page with limit={_PAGE} held {len(events)} events"
        pages += 1 if events else 0
        out.extend(e["message"] for e in events)
        token = page.get("nextToken")
        if not token:
            return out, pages
        if time.monotonic() > deadline:
            raise AssertionError(f"walk starting startFromHead={first_head} still paging")
        extra = {} if later_head is None else {"startFromHead": later_head}
        page = logs.filter_log_events(**window, limit=_PAGE, nextToken=token, **extra)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """startFromHead orders only the first FilterLogEvents page: a nextToken keeps the direction it
    was issued in, even when a later request sends the opposite startFromHead beside it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-direction-")
    stream = "seq"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 60_000
    messages = [f"seq-{i}" for i in range(_COUNT)]
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": base + 1000 * i, "message": m} for i, m in enumerate(messages)],
    )
    window = {"logGroupName": group, "startTime": base, "endTime": base + 1000 * _COUNT}

    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(20.0, min(120.0, left - 60.0))
    while True:
        ascending, _ = _walk(logs, window, True, None, deadline)
        if len(set(ascending)) == _COUNT:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"only {sorted(set(ascending))!r} became searchable")
        time.sleep(2)
    assert ascending == messages, f"a head-first walk returned {ascending!r}, expected {messages!r}"

    newest_first = list(reversed(messages))
    descending, _ = _walk(logs, window, False, None, deadline)
    assert descending == newest_first, (
        f"a tail-first walk returned {descending!r}, expected {newest_first!r}"
    )

    tail_token_head_flag, tail_pages = _walk(logs, window, False, True, deadline)
    assert tail_pages >= 2, (
        f"the tail-first walk spanned {tail_pages} page(s) with events; limit={_PAGE} needs 2 or more"
    )
    assert tail_token_head_flag == newest_first, (
        f"a tail-first walk whose later pages sent startFromHead=true returned "
        f"{tail_token_head_flag!r}; the nextToken's descending order {newest_first!r} must win"
    )

    head_token_tail_flag, head_pages = _walk(logs, window, True, False, deadline)
    assert head_pages >= 2, (
        f"the head-first walk spanned {head_pages} page(s) with events; limit={_PAGE} needs 2 or more"
    )
    assert head_token_tail_flag == messages, (
        f"a head-first walk whose later pages sent startFromHead=false returned "
        f"{head_token_tail_flag!r}; the nextToken's ascending order {messages!r} must win"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
