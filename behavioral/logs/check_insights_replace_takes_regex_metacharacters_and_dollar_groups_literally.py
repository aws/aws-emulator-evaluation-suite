"""insights-replace-takes-regex-metacharacters-and-dollar-groups-literally."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-replace-takes-regex-metacharacters-and-dollar-groups-literally"
GROUP = "insights"
SERVICES = ["logs"]

_VALUES = {
    "v1": "m.n",
    "v2": "a$b",
    "v3": "p*q",
    "v4": 'say "hi"',
    "v5": "it's",
    "v6": "(q)",
    "v7": "x$1y",
    "v8": "abc",
}

# Column -> (Insights call, the result computed from the planted value). replace() is a literal
# substitution; regexReplace() on the same arguments is its regular-expression neighbour.
_COLUMNS = {
    "dot": ("replace(s, '.', '!')", lambda s: s.replace(".", "!")),
    "star": ("replace(s, '*', '+')", lambda s: s.replace("*", "+")),
    "dollar": ("replace(s, '$', 'D')", lambda s: s.replace("$", "D")),
    "group_ref": ("replace(s, '$1', 'one')", lambda s: s.replace("$1", "one")),
    "paren": ("replace(s, '(', '[')", lambda s: s.replace("(", "[")),
    "whole_ref": ("replace(s, 'a', '<$0>')", lambda s: s.replace("a", "<$0>")),
    "quote_sq": ("replace(s, '\\'', 'q')", lambda s: s.replace("'", "q")),
    "quote_dq": ('replace(s, "\\"", "Q")', lambda s: s.replace('"', "Q")),
    "rx_dot": ("regexReplace(s, '.', '!')", lambda s: re.sub(r".", "!", s)),
    "rx_ref": ("regexReplace(s, 'a', '<$0>')", lambda s: re.sub(r"a", "<a>", s)),
    "rx_class": ("regexReplace(s, '[*]', '+')", lambda s: re.sub(r"[*]", "+", s)),
}


def _left(ctx, ceiling: float = 240.0) -> float:
    """Seconds a single wait may take before teardown needs the rest."""
    remaining = ctx.time_left()
    return ceiling if remaining is None else max(20.0, min(ceiling, remaining - 45.0))


def _forget_group(logs, group: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _answer(logs, group: str, window, text: str) -> list:
    """Rows of one Insights query that ran to completion, @ptr removed."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    cutoff = time.monotonic() + 60
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        assert time.monotonic() < cutoff, f"{text!r} still {res['status']!r} after 60s"
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}, expected 'Complete'"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """replace() matches its search text literally, so '.', '*', '$' and '(' are plain characters and
    '$0' or '$1' are no group references; escaped quotes work, while regexReplace() reads them as regex.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqliteral-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_forget_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="text")

    t0 = int(time.time() * 1000) - 60_000
    put = logs.put_log_events(logGroupName=group, logStreamName="text", logEvents=[
        {"timestamp": t0 + i, "message": json.dumps({"k": k, "s": s})}
        for i, (k, s) in enumerate(_VALUES.items())
    ])
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    window = (now - 1800, now + 300)

    # Insights indexes new events asynchronously; wait until all of them are searchable.
    deadline = time.monotonic() + _left(ctx)
    while True:
        seen = _answer(logs, group, window, "fields k")
        if len(seen) == len(_VALUES):
            break
        assert time.monotonic() < deadline, f"{len(seen)} of {len(_VALUES)} events searchable before the deadline"
        time.sleep(2)

    projection = ", ".join(f"{call} as {name}" for name, (call, _) in _COLUMNS.items())
    rows = {r.get("k"): r for r in _answer(logs, group, window, f"fields k, s, {projection} | sort k asc")}
    assert sorted(rows) == sorted(_VALUES), f"expected one row per planted value, got {sorted(rows)!r}"
    for k, value in _VALUES.items():
        row = rows[k]
        assert row.get("s") == value, f"{k}: s read back as {row.get('s')!r}, planted {value!r}"
        for name, (call, expect) in _COLUMNS.items():
            want = expect(value)
            assert row.get(name) == want, f"{k}: {call} on {value!r} gave {row.get(name)!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
