"""insights-sorts-first-ignores-case-and-events-without-the-field."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sorts-first-ignores-case-and-events-without-the-field"
GROUP = "insights-query"
SERVICES = ["logs"]

_FINISHED = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}

# Per key, the label each event carries; None writes an event with no label field at all.
_LABELS = {
    "mixed": ["Zeta", "alpha", "Beta"],
    "fruit": ["banana", "Cherry"],
    "sparse": [None, "delta"],
    "bare": [None, None],
    "numbered": ["item10", "Item9"],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is already gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _natural_caseless(text: str):
    """Sort key comparing digit runs by value and letters without regard to case."""
    return [(0, int(part)) if part.isdigit() else (1, part.lower())
            for part in re.split(r"(\d+)", text) if part]


def _query_rows(logs, request: dict, *, budget_s: float = 90.0) -> list[dict]:
    """Start one query, wait for it to finish Complete, and return its rows as dicts."""
    query_id = logs.start_query(**request)["queryId"]
    give_up = time.monotonic() + budget_s
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] in _FINISHED:
            assert answer["status"] == "Complete", (
                f"query {request['queryString']!r} ended {answer['status']!r}: {answer!r}")
            return [{cell["field"]: cell["value"] for cell in row} for row in answer["results"]]
        assert time.monotonic() < give_up, (
            f"query {request['queryString']!r} still {answer['status']!r} after {budget_s}s")
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats sortsFirst(f) by key picks each key's value in case-insensitive natural order, skips
    events lacking f, and leaves f out of the row of a key where no event carries it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-sortcase-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda name=group: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="labels")

    events = []
    for key, labels in _LABELS.items():
        for label in labels:
            body = {"key": key} if label is None else {"key": key, "label": label}
            events.append(json.dumps(body))
    origin_ms = int(time.time() * 1000) - 120_000
    logs.put_log_events(logGroupName=group, logStreamName="labels", logEvents=[
        {"timestamp": origin_ms + i * 500, "message": m} for i, m in enumerate(events)])
    window = {"logGroupNames": [group], "startTime": origin_ms // 1000 - 60,
              "endTime": origin_ms // 1000 + 300}

    # Written events reach the query engine after a short ingestion delay.
    total = [{"events": str(len(events))}]
    pause = 1.0
    for _ in range(12):
        tally = _query_rows(logs, {**window, "queryString": "stats count(*) as events"})
        if tally == total:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)
    assert tally == total, f"the group never answered {total!r}; last tally {tally!r}"

    query = "stats sortsFirst(label) as first_label, count(*) as n by key | sort key asc"
    rows = _query_rows(logs, {**window, "queryString": query})

    expected = []
    for key in sorted(_LABELS):
        present = [label for label in _LABELS[key] if label is not None]
        row = {"key": key}
        if present:
            row["first_label"] = min(present, key=_natural_caseless)
        row["n"] = str(len(_LABELS[key]))
        expected.append(row)
    assert rows == expected, f"{query!r} returned {rows!r}, expected {expected!r}"

    # A byte-order sort would pick Beta, Cherry and item10; the rows above must not.
    picked = {row["key"]: row.get("first_label") for row in rows}
    assert (picked["mixed"], picked["fruit"], picked["numbered"]) == ("alpha", "banana", "Item9"), (
        f"sortsFirst followed byte order or another rule: {picked!r}")
    assert "first_label" not in rows[[r["key"] for r in rows].index("bare")], (
        f"a key with no label carried a first_label cell: {rows!r}")

    overall = _query_rows(logs, {**window, "queryString": "stats sortsFirst(label) as first_label"})
    every = [label for labels in _LABELS.values() for label in labels if label is not None]
    want = [{"first_label": min(every, key=_natural_caseless)}]
    assert overall == want, f"ungrouped sortsFirst returned {overall!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
