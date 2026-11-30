"""insights-unnest-emits-one-record-per-list-element."""
from __future__ import annotations

import json
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unnest-emits-one-record-per-list-element"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
# One event per id; `items` takes each shape unnest documents: a list, a map and a string.
_DOCS = {
    "order-a": [{"sku": "p1"}, {"sku": "p2"}, {"sku": "p3"}],
    "order-b": [{"sku": "p9"}],
    "order-c": {"sku": "p5"},
    "order-d": "loose",
    "order-e": [],
}
_UNNEST = "fields jsonParse(@message) as doc | unnest doc.items into item | display oid, item.sku, item"


def _drop_missing(undo):
    """Run ``undo``; a resource already gone is the only error that passes."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _rows(result):
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in result["results"]]


def _query(logs, group, text, window, deadline):
    """Run ``text`` once over ``group`` and return its terminal GetQueryResults answer."""
    qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"query {text!r} still {got['status']!r} at its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`unnest` turns a jsonParse list into one record per element, keeps a map or string as a
    one-item list, and keeps an event whose list is empty as one record without the new field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unnest.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqunnest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_missing(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="orders", logEvents=[
        {"timestamp": now_ms - 15_000 + i * 300, "message": json.dumps({"oid": oid, "items": items})}
        for i, (oid, items) in enumerate(_DOCS.items())
    ])
    window = (now_ms // 1000 - 900, now_ms // 1000 + 300)
    left = ctx.time_left()
    deadline = time.monotonic() + (180 if left is None else max(30, min(180, left - 60)))

    # Without unnest the same projection yields exactly one record per event.
    plain: list = []
    for _ in range(10):
        result = _query(logs, group, "fields jsonParse(@message) as doc | display oid", window, deadline)
        assert result["status"] == "Complete", f"the projection query ended {result['status']!r}"
        plain = _rows(result)
        if len(plain) == len(_DOCS) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert Counter(r.get("oid") for r in plain) == Counter(list(_DOCS)), (
        f"the projection without unnest returned {plain!r}; expected one row per seeded event"
    )

    result = _query(logs, group, _UNNEST, window, deadline)
    assert result["status"] == "Complete", f"the unnest query ended {result['status']!r}"
    rows = _rows(result)
    per_event = Counter(r.get("oid") for r in rows)
    want_counts = {"order-a": 3, "order-b": 1, "order-c": 1, "order-d": 1, "order-e": 1}
    assert dict(per_event) == want_counts, (
        f"unnest produced records per event {dict(per_event)!r}; expected {want_counts!r}"
    )
    for oid in ("order-a", "order-b", "order-c"):
        elements = _DOCS[oid] if isinstance(_DOCS[oid], list) else [_DOCS[oid]]
        want = sorted(
            ({"oid": oid, "item.sku": e["sku"], "item": json.dumps(e, separators=(",", ":"))} for e in elements),
            key=lambda r: r["item.sku"],
        )
        got = sorted((r for r in rows if r.get("oid") == oid), key=lambda r: r.get("item.sku", ""))
        assert got == want, f"{oid} unnested to records {got!r}; expected {want!r}"
    loose = [r for r in rows if r.get("oid") == "order-d"]
    assert loose == [{"oid": "order-d", "item": "loose"}], f"a string items value unnested to {loose!r}"
    empty = [r for r in rows if r.get("oid") == "order-e"]
    assert empty == [{"oid": "order-e"}], f"an empty list unnested to {empty!r}; expected one record without item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
