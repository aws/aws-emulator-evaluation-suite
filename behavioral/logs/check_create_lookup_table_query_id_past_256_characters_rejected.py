"""create-lookup-table-query-id-past-256-characters-rejected."""
from __future__ import annotations

import csv
import io
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-lookup-table-query-id-past-256-characters-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_TOO_LONG = "Query id is blank or exceeded max length 256"
_ROWS = {("E100", "disk-full"), ("E200", "quota-reached"), ("E300", "link-down")}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call):
    """``(code, message)`` of a refused ``call``; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateLookupTable to be refused, it returned {answer!r}")


def _gone(call, code):
    """A cleanup that runs ``call`` and treats ``code`` as already deleted."""
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


def _query_until_complete(ctx, logs, group, start_s, end_s):
    """Run the projection query until it sees every stored row; returns its query id."""
    query = "fields code, label | sort code asc"
    rows = []
    for attempt in range(8):
        qid = logs.start_query(
            logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=query
        )["queryId"]
        while True:
            answer = logs.get_query_results(queryId=qid)
            if answer["status"] not in ("Scheduled", "Running"):
                break
            if _time_left(ctx) < 30:
                raise AssertionError(f"query still {answer['status']!r} as the budget ran out")
            time.sleep(2)
        assert answer["status"] == "Complete", f"query ended {answer['status']!r}"
        cells = [{f["field"]: f["value"] for f in r} for r in answer["results"]]
        rows = {(c.get("code"), c.get("label")) for c in cells}
        if rows == _ROWS:
            return qid
        if _time_left(ctx) < 60:
            break
        time.sleep(min(2 * 2 ** attempt, 30))
    raise AssertionError(f"the query never returned the stored rows; last saw {sorted(rows)!r}")


def _names_until(ctx, logs, prefix, want):
    """Table names under ``prefix``, read until they equal ``want`` or the wait runs out."""
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30))
    while True:
        names = {t["lookupTableName"] for t in
                 logs.describe_lookup_tables(lookupTableNamePrefix=prefix)["lookupTables"]}
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A lookup table builds from a completed query's id, and a 256-character id passes the length
    bound only to be refused as no query, while 257 characters breaks the bound; neither stores one.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lkq-")
    stream = "rows"
    base = ctx.unique_name("sim2real_lkq_").replace("-", "_")
    built, at_bound, past = f"{base}_built", f"{base}_at256", f"{base}_past256"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    now_ms = int(time.time() * 1000)
    events = [{"timestamp": now_ms + i, "message": json.dumps({"code": c, "label": lbl})}
              for i, (c, lbl) in enumerate(sorted(_ROWS))]
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)

    qid = _query_until_complete(ctx, logs, group, now_ms // 1000 - 300, now_ms // 1000 + 300)

    arn = logs.create_lookup_table(lookupTableName=built, queryId=qid)["lookupTableArn"]
    ctx.on_cleanup(_gone(lambda: logs.delete_lookup_table(lookupTableArn=arn),
                         "ResourceNotFoundException"))
    table = logs.get_lookup_table(lookupTableArn=arn)
    assert table["lookupTableName"] == built, f"read back table {table['lookupTableName']!r}"
    parsed = list(csv.DictReader(io.StringIO(table["tableBody"])))
    assert parsed and {"code", "label"} <= set(parsed[0]), (
        f"the table built from the query has columns {list(parsed[0]) if parsed else []!r}")
    stored = {(r["code"], r["label"]) for r in parsed}
    assert stored == _ROWS, f"the table holds {sorted(stored)!r}, expected {sorted(_ROWS)!r}"

    def drop_strays():
        """Deletes any table a refused create should not have stored."""
        try:
            tables = logs.describe_lookup_tables(lookupTableNamePrefix=base)["lookupTables"]
        except ClientError as exc:
            # The listing answers not-found when no table carries the prefix.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return
        for stray in tables:
            if stray["lookupTableName"] != built:
                logs.delete_lookup_table(lookupTableArn=stray["lookupTableArn"])

    ctx.on_cleanup(drop_strays)
    unknown = "q" * 256
    refused = _refusal(lambda: logs.create_lookup_table(lookupTableName=at_bound, queryId=unknown))
    assert refused == ("InvalidParameterException", f"The provided queryId = {unknown} is invalid"), (
        f"a 256-character id naming no query was answered {refused!r}")

    over = _refusal(lambda: logs.create_lookup_table(lookupTableName=past, queryId="q" * 257))
    assert over == ("InvalidParameterException", _TOO_LONG), f"a 257-character id was answered {over!r}"

    listed = _names_until(ctx, logs, base, {built})
    assert listed == {built}, f"tables under the check's prefix are {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
