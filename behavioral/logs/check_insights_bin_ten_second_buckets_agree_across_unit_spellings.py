"""insights-bin-ten-second-buckets-agree-across-unit-spellings."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-bin-ten-second-buckets-agree-across-unit-spellings"
GROUP = "insights-grammar"
SERVICES = ["logs"]

# Millisecond offsets from a 10-second boundary: both edges of the first bucket, the second
# bucket's first instants, and one event two buckets later so an empty bucket sits between.
_OFFSETS_MS = [0, 4_000, 9_999, 10_000, 10_001, 30_500]

_ENVELOPE = re.compile(r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
                       r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` was refused with; an accepted call raises, quoting what came back."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected StartQuery to be refused, it returned {out!r}")


def _enveloped(detail: str, message: str) -> str:
    """``detail`` in the service's error envelope, carrying the request id the message names."""
    found = _ENVELOPE.search(message)
    rid = found.group(1) if found else "<no request id>"
    return (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _insights(logs, group: str, start_s: int, end_s: int, text: str) -> list[dict]:
    """Rows of a completed Logs Insights query, each a field->value dict without @ptr."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=text
    )["queryId"]
    deadline = time.monotonic() + 120
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] == "Complete":
            return [
                {f["field"]: f["value"] for f in row if f["field"] != "@ptr"}
                for row in got["results"]
            ]
        assert got["status"] in ("Scheduled", "Running"), (
            f"query {text!r} ended {got['status']!r}, not Complete"
        )
        assert time.monotonic() < deadline, f"query {text!r} still {got['status']!r} after 120 s"
        time.sleep(1)


def _wait_indexed(logs, group: str, start_s: int, end_s: int, want: int) -> None:
    """Poll until Insights counts every planted event; ingestion is asynchronous."""
    seen = None
    for _ in range(25):
        seen = _insights(logs, group, start_s, end_s, "stats count(*) as n")
        if seen == [{"n": str(want)}]:
            return
        time.sleep(2)
    raise AssertionError(f"Insights never counted {want} events; last answer {seen!r}")


def _bucketed(stamps: list[int], width_ms: int) -> list[dict]:
    """Hand bucketing: ``{"b": UTC bucket start, "n": count}`` rows in ascending bucket order."""
    counts: dict[str, int] = {}
    for ms in stamps:
        start = datetime.datetime.fromtimestamp((ms // width_ms) * width_ms / 1000, tz=datetime.timezone.utc)
        label = start.strftime("%Y-%m-%d %H:%M:%S.000")
        counts[label] = counts.get(label, 0) + 1
    return [{"b": label, "n": str(n)} for label, n in sorted(counts.items())]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`stats ... by bin(10s)` floors each event to its UTC 10-second bucket, emits no row for an
    empty bucket, and `bin(10sec)` and `bin(10secs)` produce the same rows; a millisecond bin above
    1000ms is refused, while `bin(1000ms)` buckets by the second.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-bin10s-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="ticks")

    boundary_ms = (int(time.time()) // 10 - 9) * 10_000
    stamps = [boundary_ms + off for off in _OFFSETS_MS]
    logs.put_log_events(
        logGroupName=group,
        logStreamName="ticks",
        logEvents=[{"timestamp": ts, "message": json.dumps({"tick": i})} for i, ts in enumerate(stamps)],
    )

    start_s, end_s = boundary_ms // 1000 - 60, int(time.time()) + 600
    _wait_indexed(logs, group, start_s, end_s, len(stamps))

    expected = _bucketed(stamps, 10_000)
    assert len(expected) == 3, f"planted events should span three buckets, hand bucketing gave {expected!r}"

    rows = _insights(logs, group, start_s, end_s, "stats count(*) as n by bin(10s) as b | sort b asc")
    assert rows == expected, f"bin(10s) rows {rows!r}, hand bucketing gives {expected!r}"

    for spelling in ("10sec", "10secs"):
        same = _insights(
            logs, group, start_s, end_s, f"stats count(*) as n by bin({spelling}) as b | sort b asc"
        )
        assert same == expected, f"bin({spelling}) rows {same!r} differ from bin(10s) rows {expected!r}"

    unaliased = _insights(logs, group, start_s, end_s, "stats count(*) by bin(10s)")
    unaliased = sorted(unaliased, key=lambda r: r.get("bin(10s)", ""))
    want = [{"bin(10s)": e["b"], "count(*)": e["n"]} for e in expected]
    assert unaliased == want, f"unaliased bin(10s) rows {unaliased!r}, expected {want!r}"

    # The millisecond unit tops out at 1000: the limit buckets by the second, one past it is refused.
    per_second = _insights(
        logs, group, start_s, end_s, "stats count(*) as n by bin(1000ms) as b | sort b asc"
    )
    want_seconds = _bucketed(stamps, 1_000)
    assert per_second == want_seconds, f"bin(1000ms) rows {per_second!r}, hand bucketing gives {want_seconds!r}"

    code, msg = _refusal(
        lambda: logs.start_query(
            logGroupNames=[group], startTime=start_s, endTime=end_s,
            queryString="stats count(*) as n by bin(10000ms) as b",
        )
    )
    expected_msg = _enveloped(
        "Compile Error - Invalid bin(10000ms): value exceeds the maximum for ms (1000). Use bin(10s) instead.",
        msg,
    )
    assert (code, msg) == ("MalformedQueryException", expected_msg), (
        f"bin(10000ms) refused with {code!r} {msg!r}, expected MalformedQueryException {expected_msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
