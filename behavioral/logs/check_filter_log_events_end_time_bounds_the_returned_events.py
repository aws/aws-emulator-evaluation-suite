"""filter-log-events-end-time-bounds-the-returned-events."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-end-time-bounds-the-returned-events"
GROUP = "time-range"
SERVICES = ["logs"]

#: offsets in milliseconds from the base timestamp, one event each
_OFFSETS = [0, 1000, 2000, 3000, 4000]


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


def _search(logs, group: str, stream: str, **window) -> list[str]:
    """Every message FilterLogEvents returns for the stream and time window, following nextToken."""
    found: list[str] = []
    token = None
    while True:
        args = {"logGroupName": group, "logStreamNames": [stream], **window}
        if token:
            args["nextToken"] = token
        page = logs.filter_log_events(**args)
        found.extend(e["message"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """FilterLogEvents returns no event stamped later than endTime and keeps one stamped exactly at it,
    so a time window read back drops the later events of the same stream and nothing else.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-endtime-")
    stream = "window-stream"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 60_000
    names = [f"evt-{i}" for i in range(len(_OFFSETS))]
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base + off, "message": n} for off, n in zip(_OFFSETS, names)],
    )

    # Written events become searchable shortly after PutLogEvents returns.
    deadline = time.monotonic() + max(5.0, min(180.0, (ctx.time_left() or 900.0) - 60))
    while True:
        every = _search(logs, group, stream)
        if sorted(every) == names or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(every) == names, f"the written events never all became searchable: {every!r}"

    at_middle = _search(logs, group, stream, startTime=base, endTime=base + 2000)
    assert at_middle == names[:3], (
        f"endTime equal to the third event's timestamp returned {at_middle!r}, expected {names[:3]!r}"
    )

    before_middle = _search(logs, group, stream, startTime=base, endTime=base + 1999)
    assert before_middle == names[:2], (
        f"endTime one millisecond before the third event returned {before_middle!r}, "
        f"expected {names[:2]!r}"
    )

    open_start = _search(logs, group, stream, endTime=base + 3000)
    assert open_start == names[:4], (
        f"endTime alone at the fourth event's timestamp returned {open_start!r}, expected {names[:4]!r}"
    )

    before_all = _search(logs, group, stream, startTime=base - 10_000, endTime=base - 1)
    assert before_all == [], f"a window ending before the first event returned {before_all!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
