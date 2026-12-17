"""insights-jsonparse-scalar-json-text-yields-no-map-or-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-jsonparse-scalar-json-text-yields-no-map-or-list"
GROUP = "insights"
SERVICES = ["logs"]

# Field `src` of each event: JSON scalars, which are no map or list, beside objects and an array.
_SCALARS = {"num": "42", "str": "\"text\"", "bool": "true", "nil": "null"}
_STRUCTURES = {"obj": "{\"x\": 1}", "padded": " {\"x\": 2} ", "empty": "{}", "arr": "[1, 2]"}
_PROJECTION = (
    "fields tag, jsonParse(src) as doc"
    " | fields tag, jsonStringify(doc) as text, ispresent(doc) as has, doc.x as x, isempty(doc) as blank"
    " | sort tag asc"
)


def _seconds(ctx, ceiling: float = 240.0) -> float:
    """What is left of the check's budget for one wait, keeping room for teardown."""
    left = ctx.time_left()
    return ceiling if left is None else max(20.0, min(ceiling, left - 45.0))


def _delete_group(logs, group: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _finished(logs, group: str, window, text: str, wait_s: float) -> list:
    """Rows of one Insights query once it leaves Scheduled/Running, @ptr dropped."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    deadline = time.monotonic() + wait_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        assert time.monotonic() < deadline, f"{text!r} was still {res['status']!r} after {wait_s:.0f}s"
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}, expected 'Complete'"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """jsonParse() yields a map or list only for JSON object or array text: number, string, true and
    null text yield an empty value, while padded, empty and array neighbours parse and stringify back.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqjson-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="docs")

    planted = {**_SCALARS, **_STRUCTURES}
    first_ms = int(time.time() * 1000) - 60_000
    put = logs.put_log_events(logGroupName=group, logStreamName="docs", logEvents=[
        {"timestamp": first_ms + i, "message": json.dumps({"tag": tag, "src": src})}
        for i, (tag, src) in enumerate(sorted(planted.items()))
    ])
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    window = (now - 1800, now + 300)

    # New events reach Insights asynchronously: re-run a plain projection until all are searchable.
    deadline = time.monotonic() + _seconds(ctx)
    while True:
        seen = _finished(logs, group, window, "fields tag", 60.0)
        if len(seen) == len(planted):
            break
        assert time.monotonic() < deadline, f"only {len(seen)} of {len(planted)} events became searchable"
        time.sleep(2)

    rows = {r.get("tag"): r for r in _finished(logs, group, window, _PROJECTION, 60.0)}
    assert sorted(rows) == sorted(planted), f"expected one row per planted tag, got tags {sorted(rows)!r}"

    for tag, src in _SCALARS.items():
        row = rows[tag]
        assert "doc" not in row, f"jsonParse({src!r}) produced {row.get('doc')!r}; a JSON scalar is no map or list"
        assert row.get("has") == "0", f"ispresent(jsonParse({src!r})) was {row.get('has')!r}, expected '0'"
        assert row.get("text") == "", f"jsonStringify of jsonParse({src!r}) was {row.get('text')!r}, expected ''"

    for tag, src in _STRUCTURES.items():
        row = rows[tag]
        compact = json.dumps(json.loads(src), separators=(",", ":"))
        assert row.get("doc") == compact, f"jsonParse({src!r}) shown as {row.get('doc')!r}, expected {compact!r}"
        assert row.get("text") == compact, (
            f"jsonStringify(jsonParse({src!r})) was {row.get('text')!r}, expected {compact!r}"
        )
        assert row.get("has") == "1", f"ispresent(jsonParse({src!r})) was {row.get('has')!r}, expected '1'"
        parsed = json.loads(src)
        if isinstance(parsed, dict) and "x" in parsed:
            assert row.get("x") == str(parsed["x"]), f"doc.x of {src!r} was {row.get('x')!r}, expected {parsed['x']!r}"
        else:
            assert "x" not in row, f"doc.x of {src!r} gave {row.get('x')!r}, expected no value"

    # A map or list is null to string functions, so isempty() reports every row's doc as empty.
    blanks = {tag: rows[tag].get("blank") for tag in planted}
    assert set(blanks.values()) == {"1"}, f"isempty(doc) per tag was {blanks!r}, expected '1' for every tag"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
