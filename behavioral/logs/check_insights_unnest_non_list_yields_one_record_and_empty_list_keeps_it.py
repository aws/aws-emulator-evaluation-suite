"""insights-unnest-non-list-yields-one-record-and-empty-list-keeps-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unnest-non-list-yields-one-record-and-empty-list-keeps-it"
GROUP = "query-grammar"
SERVICES = ["logs"]

# One event per operand shape that unnest can meet, keyed by `shape`.
_DOCS = [
    {"shape": "list", "load": [11, 22, 33]},
    {"shape": "map", "load": {"zone": "z1"}},
    {"shape": "text", "load": "lone"},
    {"shape": "number", "load": 42},
    {"shape": "empty", "load": []},
    {"shape": "missing"},
]
_QUERY = "fields jsonParse(@message) as doc | unnest doc.load into part | display doc.shape, part"
_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout"}


def _drop_group(logs, name: str):
    """Delete ``name``; a group that is already gone is the only refusal accepted."""

    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _rows(logs, group: str, span: tuple[int, int], text: str) -> list[dict]:
    """Field maps of the rows a completed query returns."""
    qid = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1], queryString=text)["queryId"]
    limit = time.monotonic() + 120
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _TERMINAL:
            break
        if time.monotonic() > limit:
            raise AssertionError(f"{text!r} had not finished after 120 s: {res['status']!r}")
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} finished as {res['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """unnest turns a list into one record per element and a map, string or number into exactly one
    record; an empty list or an absent field keeps its record, with no target field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unnest.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqunnest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="docs")

    t0 = int(time.time() * 1000) - 20_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="docs",
        logEvents=[{"timestamp": t0 + i, "message": json.dumps(d)} for i, d in enumerate(_DOCS)],
    )
    span = (int(time.time()) - 600, int(time.time()) + 300)

    # Wait for ingestion: the plain count must cover every planted document first.
    seen = None
    for _ in range(20):
        seen = _rows(logs, group, span, "stats count(*) as docs")
        if seen == [{"docs": str(len(_DOCS))}]:
            break
        time.sleep(2)
    else:
        raise AssertionError(f"only {seen!r} of {len(_DOCS)} documents became queryable")

    rows = _rows(logs, group, span, _QUERY)
    by_shape: dict[str, list] = {}
    for r in rows:
        by_shape.setdefault(r.get("doc.shape"), []).append(r.get("part"))

    assert sorted(by_shape) == sorted(d["shape"] for d in _DOCS), (
        f"unnest kept records for shapes {sorted(by_shape)!r}; every one of the "
        f"{len(_DOCS)} documents must still be represented"
    )
    assert sorted(by_shape["list"]) == ["11", "22", "33"], (
        f"a three-element list unnested to {by_shape['list']!r}, expected one record per element"
    )
    assert by_shape["text"] == ["lone"] and by_shape["number"] == ["42"], (
        f"a string unnested to {by_shape['text']!r} and a number to {by_shape['number']!r}; "
        "each is a list of one item"
    )
    maps = by_shape["map"]
    assert len(maps) == 1 and json.loads(maps[0]) == {"zone": "z1"}, (
        f"a map unnested to {maps!r}, expected the single map itself as one record"
    )
    assert by_shape["empty"] == [None] and by_shape["missing"] == [None], (
        f"an empty list gave {by_shape['empty']!r} and an absent field {by_shape['missing']!r}; "
        "each must keep one record with no target field"
    )
    assert len(rows) == 8, f"unnest returned {len(rows)} records in all, expected 3 + 1 + 1 + 1 + 1 + 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
