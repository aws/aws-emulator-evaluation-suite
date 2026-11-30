"""insights-jsonparse-reaches-nested-keys-list-items-and-backticked-names."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-jsonparse-reaches-nested-keys-list-items-and-backticked-names"
GROUP = "insights"
SERVICES = ["logs"]

_DOC = {"order": {"lines": [{"sku": "first"}, {"sku": "second"}]}, "user.id": "u-77"}
_LIST = ["head", "tail"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _one_run(logs, group: str, query: str, budget_s: float) -> list[dict]:
    now = int(time.time())
    qid = logs.start_query(
        logGroupName=group, startTime=now - 1800, endTime=now + 120, queryString=query
    )["queryId"]
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{query!r} was still {res['status']!r} after {budget_s:.0f}s")
        time.sleep(1.0)
    assert res["status"] == "Complete", f"{query!r} finished {res['status']!r}, expected 'Complete'"
    return [{c["field"]: c.get("value") for c in r if c["field"] != "@ptr"} for r in res["results"]]


def _rows_for(ctx, logs, group: str, query: str, tags_wanted: set[str]) -> dict[str, dict]:
    """Repeat ``query`` until each planted tag has a row; new events are searchable eventually."""
    stop = time.monotonic() + max(90.0, min(200.0, _time_left(ctx) - 40.0))
    while True:
        rows = _one_run(logs, group, query, max(20.0, min(90.0, stop - time.monotonic())))
        found = {r.get("tag"): r for r in rows}
        if set(found) == tags_wanted and len(rows) == len(tags_wanted):
            return found
        if time.monotonic() > stop:
            raise AssertionError(f"{query!r} rows {rows!r}; expected one per tag in {sorted(tags_wanted)}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """jsonParse() turns a JSON string field into a map or list whose nested keys, list indexes and
    backticked dotted names resolve to the stored values, and a non-JSON string yields no value.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqjson-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="docs")

    planted = {
        "map": json.dumps(_DOC),
        "list": json.dumps(_LIST),
        "text": "plain words, not JSON",
    }
    base = int(time.time() * 1000) - 25_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="docs",
        logEvents=[
            {"timestamp": base + i, "message": json.dumps({"tag": tag, "raw": raw})}
            for i, (tag, raw) in enumerate(planted.items())
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    query = (
        "fields tag, jsonParse(raw) as doc"
        " | fields tag, doc.order.lines[1].sku as second_sku, doc.order.lines[0].sku as first_sku,"
        " doc.`user.id` as uid, doc[0] as head"
    )
    rows = _rows_for(ctx, logs, group, query, set(planted))

    m = rows["map"]
    assert m.get("second_sku") == _DOC["order"]["lines"][1]["sku"], (
        f"doc.order.lines[1].sku was {m.get('second_sku')!r}, expected 'second'"
    )
    assert m.get("first_sku") == _DOC["order"]["lines"][0]["sku"], (
        f"doc.order.lines[0].sku was {m.get('first_sku')!r}, expected 'first'"
    )
    assert m.get("uid") == _DOC["user.id"], f"doc.`user.id` was {m.get('uid')!r}, expected 'u-77'"
    assert "head" not in m, f"indexing a map with [0] gave {m.get('head')!r}, expected no value"

    lst = rows["list"]
    assert lst.get("head") == _LIST[0], f"doc[0] of a JSON array was {lst.get('head')!r}, expected 'head'"
    assert "uid" not in lst, f"a key on a JSON array gave {lst.get('uid')!r}, expected no value"

    txt = rows["text"]
    for col in ("second_sku", "first_sku", "uid", "head"):
        assert col not in txt, f"jsonParse of a non-JSON string gave {col}={txt.get(col)!r}, expected no value"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
