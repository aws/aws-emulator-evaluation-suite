"""insights-stddev-reads-only-numeric-values-of-its-field."""
from __future__ import annotations

import json
import statistics
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stddev-reads-only-numeric-values-of-its-field"
GROUP = "insights"
SERVICES = ["logs"]

# Per key, the `reading` each event carries; None means the event has no `reading` at all.
_SEEDED = {
    "pump": [2, 4, 4, 4, 5, 5, 7, 9, None],
    "valve": [10, 20, "offline"],
    "gauge": [3],
}
# A key whose events only ever carry text in the field stddev reads.
_TEXT_ONLY = ("dial", ["low", "high", "low"])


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stddev(f) is the population deviation over the events whose f is a number: events without f
    or with text in f are left out, one value gives 0, a text-only field gives no value at all.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-sdtypes-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_unless_gone(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="sensors")

    docs = []
    for key, readings in _SEEDED.items():
        for reading in readings:
            docs.append({"unit": key} if reading is None else {"unit": key, "reading": reading})
    docs.extend({"unit": _TEXT_ONLY[0], "label": word} for word in _TEXT_ONLY[1])
    base_ms = int(time.time() * 1000) - 15_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="sensors",
        logEvents=[{"timestamp": base_ms + i * 20, "message": json.dumps(d)}
                   for i, d in enumerate(docs)],
    )
    window = (base_ms // 1000 - 300, base_ms // 1000 + 600)
    _await_indexed(logs, group, window, len(docs))

    rows = _complete_rows(
        logs, group, window,
        "stats stddev(reading) as spread, stddev(reading * 2) as doubled, stddev(label) as worded"
        " by unit | sort unit asc",
    )
    by_unit = {r.get("unit"): r for r in rows}
    assert sorted(by_unit) == sorted([*_SEEDED, _TEXT_ONLY[0]]), (
        f"stddev grouped into units {sorted(map(str, by_unit))!r}, expected one row per seeded unit"
    )
    for key, readings in _SEEDED.items():
        numbers = [r for r in readings if isinstance(r, (int, float))]
        want = statistics.pstdev(numbers)
        row = by_unit[key]
        assert "spread" in row and abs(float(row["spread"]) - want) < 1e-9, (
            f"{key}: stddev(reading) gave {row.get('spread')!r}; the population deviation of the "
            f"numeric readings {numbers!r} is {want}"
        )
        assert "doubled" in row and abs(float(row["doubled"]) - 2 * want) < 1e-9, (
            f"{key}: stddev(reading * 2) gave {row.get('doubled')!r}, expected {2 * want}"
        )
        assert "worded" not in row, (
            f"{key}: stddev over a field the unit's events lack gave {row['worded']!r}"
        )
    dial = by_unit[_TEXT_ONLY[0]]
    assert "worded" not in dial and "spread" not in dial, (
        f"a unit whose label values are all text got a deviation: {dial!r}"
    )

    # The pump event without a reading still counts as an event, but not as a reading.
    counts = _complete_rows(
        logs, group, window,
        f"filter unit = '{next(iter(_SEEDED))}' | stats count(reading) as readings, count(*) as events",
    )
    pump = next(iter(_SEEDED.values()))
    want_counts = [{"readings": str(sum(r is not None for r in pump)), "events": str(len(pump))}]
    assert counts == want_counts, f"pump counts were {counts!r}, expected {want_counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
