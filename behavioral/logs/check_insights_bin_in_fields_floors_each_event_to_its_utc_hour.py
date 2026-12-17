"""insights-bin-in-fields-floors-each-event-to-its-utc-hour."""
from __future__ import annotations

import datetime
import json
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-bin-in-fields-floors-each-event-to-its-utc-hour"
GROUP = "insights"
SERVICES = ["logs"]

_HOUR_MS = 3_600_000
# Offsets from the start of an hour two hours back: either side of the next hour's first instant.
_OFFSETS_MS = (120_000, 1_800_000, _HOUR_MS - 1, _HOUR_MS, _HOUR_MS + 1, _HOUR_MS + 2_700_000)


def _delete_unless_gone(undo):
    """Cleanup that runs ``undo`` and tolerates only the log group already being gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _complete_rows(logs, group: str, window: tuple[int, int], text: str) -> list[dict]:
    """The rows of ``text`` over ``window`` once the query is Complete, @ptr dropped."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    give_up = time.monotonic() + 120
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"}
                    for row in res["results"]]
        assert res["status"] in ("Scheduled", "Running"), (
            f"{text!r} finished as {res['status']!r} instead of Complete"
        )
        assert time.monotonic() < give_up, f"{text!r} was still {res['status']!r} after 120 s"
        time.sleep(1)


def _await_indexed(logs, group: str, window: tuple[int, int], total: int) -> None:
    """Insights indexes asynchronously: re-count until every seeded event is visible."""
    last = None
    for _ in range(25):
        last = _complete_rows(logs, group, window, "stats count(*) as seen")
        if last == [{"seen": str(total)}]:
            return
        time.sleep(2)
    raise AssertionError(f"Insights never counted all {total} seeded events; last count {last!r}")


def _shown(ms: int) -> str:
    """An epoch-millisecond instant in the UTC form Insights renders timestamps in."""
    at = datetime.datetime.fromtimestamp(ms / 1000, tz=datetime.timezone.utc)
    return at.strftime("%Y-%m-%d %H:%M:%S.") + f"{ms % 1000:03d}"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """bin(1h) in `fields` gives each event its UTC hour start, equal to datefloor(@timestamp, 1h),
    and grouping by it matches `stats by bin(1h)`; bin(60m) and bin(24h) equal bin(1h) and bin(1d).

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-binfld-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_unless_gone(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="ticks")

    hour0 = (int(time.time() * 1000) // _HOUR_MS - 2) * _HOUR_MS
    stamps = [hour0 + off for off in _OFFSETS_MS]
    logs.put_log_events(
        logGroupName=group,
        logStreamName="ticks",
        logEvents=[{"timestamp": t, "message": json.dumps({"seq": i})} for i, t in enumerate(stamps)],
    )
    window = (hour0 // 1000 - 600, hour0 // 1000 + 3 * 3600)
    _await_indexed(logs, group, window, len(stamps))

    per_event = _complete_rows(
        logs, group, window,
        "fields bin(1h) as hr, datefloor(@timestamp, 1h) as floored, seq | sort seq asc",
    )
    got = [(r.get("seq"), r.get("hr"), r.get("floored")) for r in per_event]
    want = [(str(i), _shown(t - t % _HOUR_MS), _shown(t - t % _HOUR_MS))
            for i, t in enumerate(stamps)]
    assert got == want, f"per-event (seq, bin(1h), datefloor) were {got!r}, expected {want!r}"

    hours = Counter(t - t % _HOUR_MS for t in stamps)
    want_hours = [{"hr": _shown(h), "n": str(n)} for h, n in sorted(hours.items())]
    grouped = _complete_rows(
        logs, group, window, "fields bin(1h) as hr | stats count(*) as n by hr | sort hr asc"
    )
    assert grouped == want_hours, f"grouping by a fields bin(1h) gave {grouped!r}, expected {want_hours!r}"
    for spelled in ("1h", "60m"):
        rows = _complete_rows(
            logs, group, window, f"stats count(*) as n by bin({spelled}) as hr | sort hr asc"
        )
        assert rows == want_hours, f"stats by bin({spelled}) gave {rows!r}, expected {want_hours!r}"

    days = Counter(t - t % (24 * _HOUR_MS) for t in stamps)
    want_days = [{"day": _shown(d), "n": str(n)} for d, n in sorted(days.items())]
    for spelled in ("1d", "24h"):
        rows = _complete_rows(
            logs, group, window, f"stats count(*) as n by bin({spelled}) as day | sort day asc"
        )
        assert rows == want_days, f"stats by bin({spelled}) gave {rows!r}, expected {want_days!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
