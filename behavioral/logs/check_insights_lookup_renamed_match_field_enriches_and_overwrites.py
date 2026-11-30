"""insights-lookup-renamed-match-field-enriches-and-overwrites."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-lookup-renamed-match-field-enriches-and-overwrites"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_TABLE = {"E100": ("disk full", "storage"), "E200": ("timeout", "network")}

# (errcode, preset label or None) per event, in timestamp order.
_EVENTS = [("E100", None), ("E200", "stale"), ("E999", "orphan"), ("E100", None)]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`lookup T code as errcode OUTPUT ...` joins a table column to a differently named event field,
    overwriting an event's own value on a match and keeping it on a miss; an event lacking the match
    field, as under a direct `lookup T code`, keeps its own fields.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Lookup.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lookup-as-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="errors")

    table = ctx.unique_name("sim2real_lookup_as_").replace("-", "_")
    body = "code,label,team\n" + "".join(f"{c},{lbl},{team}\n" for c, (lbl, team) in _TABLE.items())
    table_arn = logs.create_lookup_table(
        lookupTableName=table, tableBody=body, tags={"sim2real": CHECK}
    )["lookupTableArn"]
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_lookup_table(lookupTableArn=table_arn), "ResourceNotFoundException")
    )

    now_ms = int(time.time() * 1000)
    planted = []
    for i, (code, preset) in enumerate(_EVENTS):
        doc = {"errcode": code, "seq": i}
        if preset is not None:
            doc["label"] = preset
        planted.append({"timestamp": now_ms - 30_000 + i * 1_000, "message": json.dumps(doc)})
    logs.put_log_events(logGroupName=group, logStreamName="errors", logEvents=planted)
    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 600

    seen = None
    for _ in range(25):
        seen = _insights(logs, group, start_s, end_s, "stats count(*) as n")
        if seen == [{"n": str(len(_EVENTS))}]:
            break
        time.sleep(2)
    else:
        raise AssertionError(f"Insights never counted {len(_EVENTS)} events; last answer {seen!r}")

    expected = []
    for code, preset in _EVENTS:
        row = {"errcode": code}
        if code in _TABLE:
            row["label"], row["team"] = _TABLE[code]
        elif preset is not None:
            row["label"] = preset
        expected.append(row)
    renamed = _insights(
        logs, group, start_s, end_s,
        f"lookup {table} code as errcode OUTPUT label, team "
        "| display errcode, label, team | sort @timestamp asc",
    )
    assert renamed == expected, f"`code as errcode` lookup rows {renamed!r}, expected {expected!r}"

    # Direct form: no event carries a code field, so lookup leaves every event as it was.
    direct = _insights(
        logs, group, start_s, end_s,
        f"lookup {table} code OUTPUT label, team | display errcode, label, team | sort @timestamp asc",
    )
    want_direct = [
        {"errcode": code, **({"label": preset} if preset is not None else {})} for code, preset in _EVENTS
    ]
    assert direct == want_direct, (
        f"direct-name lookup on an absent field gave {direct!r}, expected the events' own fields {want_direct!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
