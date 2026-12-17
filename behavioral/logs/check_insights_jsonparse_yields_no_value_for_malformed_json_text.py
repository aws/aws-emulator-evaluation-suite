"""insights-jsonparse-yields-no-value-for-malformed-json-text."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-jsonparse-yields-no-value-for-malformed-json-text"
GROUP = "insights-json-functions"
SERVICES = ["logs"]

# tag -> the string field jsonParse() reads
_PARSED = {
    "object": '{"k":"v"}',
    "padded": ' {"k":"v"} ',
    "quoted": "{'k':'v'}",
    "trailing_comma": '{"k":"v",}',
    "repeated_key": '{"k":"u","k":"v"}',
}
_ARRAY = {"array": '["v"]'}
_EMPTY = {
    "truncated": '{"k":"v"',
    "truncated_array": '["v"',
    "bare_key": '{k:"v"}',
    "trailing_text": '{"k":"v"} x',
    "number": "5",
    "string": '"v"',
    "null": "null",
}
_ENDED = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _gone_ok(fn, *missing: str):
    """Cleanup that tolerates only the listed not-found codes and raises on any other failure."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 30.0))


def _rows(ctx, logs, group: str, window, text: str) -> list[dict]:
    qid = logs.start_query(
        logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _ENDED:
            break
        assert time.monotonic() < stop, f"{text!r} still {res['status']!r} at its deadline"
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}, expected 'Complete'"
    return [{c["field"]: c["value"] for c in row if not c["field"].startswith("@")} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """jsonParse() of truncated, bare-keyed or trailing-text JSON, or of a JSON scalar, yields no
    value, while its well-formed object and array neighbours parse into a map and a list.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ins-jsonparse-bad-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="s")

    planted = {**_PARSED, **_ARRAY, **_EMPTY}
    t0 = int(time.time() * 1000) - 60_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="s",
        logEvents=[
            {"timestamp": t0 + i * 100, "message": json.dumps({"tag": tag, "doc": raw})}
            for i, (tag, raw) in enumerate(planted.items())
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    window = (t0 // 1000 - 300, t0 // 1000 + 300)

    stop = time.monotonic() + _wait_s(ctx, 180.0)
    while True:
        counted = _rows(ctx, logs, group, window, "stats count(*) as c")
        c = int(counted[0]["c"]) if counted else 0
        if c == len(planted):
            break
        assert c < len(planted), f"count(*) reached {c}, more than the {len(planted)} events planted"
        assert time.monotonic() < stop, f"only {c} of {len(planted)} events became queryable"
        time.sleep(2)

    rows = _rows(
        ctx, logs, group, window,
        "fields tag, jsonParse(doc) as m | fields tag, m.k as k, m[0] as first, jsonStringify(m) as js",
    )
    by_tag = {r["tag"]: r for r in rows}
    assert set(by_tag) == set(planted), f"rows came back for {sorted(by_tag)!r}, expected {sorted(planted)!r}"

    for tag in _PARSED:
        r = by_tag[tag]
        assert r.get("k") == "v", f"{planted[tag]!r}: m.k was {r.get('k')!r}, expected 'v'"
        assert r.get("js") == '{"k":"v"}', f"{planted[tag]!r}: jsonStringify gave {r.get('js')!r}"
        assert "first" not in r, f"{planted[tag]!r}: a map indexed [0] gave {r.get('first')!r}"
    arr = by_tag["array"]
    assert arr.get("first") == "v", f"m[0] of {_ARRAY['array']!r} was {arr.get('first')!r}, expected 'v'"
    assert arr.get("js") == '["v"]', f"jsonStringify of the list gave {arr.get('js')!r}, expected '[\"v\"]'"
    assert "k" not in arr, f"a key on a list gave {arr.get('k')!r}, expected no value"

    for tag, raw in _EMPTY.items():
        r = by_tag[tag]
        held = {col: r[col] for col in ("m", "k", "first") if col in r}
        assert held == {}, f"jsonParse({raw!r}) produced {held!r}, expected no value"
        assert r.get("js") == "", f"jsonStringify of jsonParse({raw!r}) gave {r.get('js')!r}, expected ''"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
