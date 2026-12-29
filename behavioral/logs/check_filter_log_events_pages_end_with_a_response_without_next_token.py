"""filter-log-events-pages-end-with-a-response-without-next-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-pages-end-with-a-response-without-next-token"
GROUP = "pagination"
SERVICES = ["logs"]

_COUNT = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's ``not_found`` codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging FilterLogEvents by nextToken ends at a response without one, having returned every event
    of the window exactly once in order, whether the limit truncates the window or covers it.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-flepages-")
    stream = "paged-stream"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 30_000
    names = [f"page-evt-{i}" for i in range(_COUNT)]
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base + i, "message": n} for i, n in enumerate(names)],
    )
    window = {"logGroupName": group, "logStreamNames": [stream],
              "startTime": base, "endTime": base + _COUNT - 1}

    def walk(limit: int) -> tuple[list[list[str]], str | None]:
        """Each page's messages, following nextToken until a response omits it or time runs out."""
        pages: list[list[str]] = []
        token = None
        stop = time.monotonic() + max(5.0, min(120.0, (ctx.time_left() or 900.0) - 60))
        while True:
            page = logs.filter_log_events(**window, limit=limit, **({"nextToken": token} if token else {}))
            pages.append([e["message"] for e in page["events"]])
            token = page.get("nextToken")
            if not token or time.monotonic() > stop:
                return pages, token

    # Written events become searchable shortly after PutLogEvents returns.
    deadline = time.monotonic() + max(5.0, min(180.0, (ctx.time_left() or 900.0) - 60))
    while True:
        wide, left = walk(100)
        if sum(len(p) for p in wide) >= _COUNT or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert left is None, "paging with limit=100 never reached a response without nextToken"
    wide_all = [m for p in wide for m in p]
    assert wide_all == names, f"paging with limit=100 returned {wide_all!r}, expected {names!r}"

    narrow, left = walk(2)
    assert left is None, "paging with limit=2 never reached a response without nextToken"
    assert all(len(p) <= 2 for p in narrow), f"a page exceeded limit=2: {narrow!r}"
    walked = [m for p in narrow for m in p]
    assert walked == names, f"paging until nextToken was absent returned {walked!r}, expected {names!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
