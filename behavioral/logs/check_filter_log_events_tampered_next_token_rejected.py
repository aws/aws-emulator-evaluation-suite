"""filter-log-events-tampered-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-tampered-next-token-rejected"
GROUP = "pagination"
SERVICES = ["logs"]

_REFUSED = ("InvalidParameterException", "The specified nextToken is invalid.")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _one_char_changed(token: str) -> str:
    """The token with its middle character swapped for a different token-alphabet character."""
    i = len(token) // 2
    swap = "A" if token[i] != "A" else "B"
    return token[:i] + swap + token[i + 1:]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """FilterLogEvents pages through a group with the nextToken it returned, refuses that token with
    one character altered, and the issued token still returns its same page afterwards.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-fle-tok-")
    stream = "paged-stream"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"
    ))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    start = int(time.time() * 1000) - 8000
    wanted = [f"record-{n}" for n in range(4)]
    put = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": start + n, "message": m} for n, m in enumerate(wanted)],
    )
    assert "rejectedLogEventsInfo" not in put, f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    def page(token=None):
        args = {"logGroupName": group, "startTime": start, "limit": 2}
        if token:
            args["nextToken"] = token
        return logs.filter_log_events(**args)

    def walk():
        """(first page's nextToken, every message in page order) following tokens to the end."""
        first = page()
        seen = [e["message"] for e in first["events"]]
        token = first.get("nextToken")
        nxt = token
        for _ in range(10):
            if not nxt:
                break
            more = page(nxt)
            seen.extend(e["message"] for e in more["events"])
            nxt = more.get("nextToken")
        return token, seen

    deadline = time.monotonic() + 60
    while True:
        token, seen = walk()
        if token and sorted(seen) == wanted:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"paging never returned all of {wanted!r}; saw {seen!r}, token {bool(token)}")
        time.sleep(2)
    assert len(seen) == len(set(seen)), f"paging returned an event twice: {seen!r}"

    issued = page(token)
    issued_ids = [e["eventId"] for e in issued["events"]]
    assert issued_ids, "the issued token's page returned no events"

    got = _refusal(lambda: page(_one_char_changed(token)))
    assert got == _REFUSED, f"an altered token was refused with {got!r}, expected {_REFUSED!r}"

    replay = page(token)
    replay_ids = [e["eventId"] for e in replay["events"]]
    assert replay_ids == issued_ids, (
        f"after the refusal the issued token returned {len(replay_ids)} event id(s) differing from "
        f"its earlier {len(issued_ids)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
