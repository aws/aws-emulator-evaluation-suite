"""create-lookup-table-with-both-body-and-query-id-rejected."""
from __future__ import annotations

import csv
import io
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-lookup-table-with-both-body-and-query-id-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_ONE_SOURCE = "Exactly one of tableBody or queryId must be provided, but not both"
_UPLOADED = "region,owner\nwest,team-a\neast,team-b\n"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _code_and_message(call):
    """``(code, message)`` of a refused ``call``; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateLookupTable to be refused, it returned {answer!r}")


def _ignore_missing(call):
    """A cleanup running ``call`` where ResourceNotFoundException means already deleted."""
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _finished_query(ctx, logs, group, window, want):
    """Id of a completed query over ``group`` whose ``host`` values equal ``want``."""
    seen = set()
    for attempt in range(8):
        qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                               queryString="fields host, zone")["queryId"]
        status = "Scheduled"
        while status in ("Scheduled", "Running"):
            if _time_left(ctx) < 30:
                raise AssertionError(f"query still {status!r} as the budget ran out")
            time.sleep(2)
            reply = logs.get_query_results(queryId=qid)
            status = reply["status"]
        assert status == "Complete", f"query finished as {status!r}"
        seen = {f["value"] for row in reply["results"] for f in row if f["field"] == "host"}
        if seen == want:
            return qid
        if _time_left(ctx) < 60:
            break
        time.sleep(min(2 * 2 ** attempt, 30))
    raise AssertionError(f"the query never saw hosts {sorted(want)!r}; last saw {sorted(seen)!r}")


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
    """CreateLookupTable takes exactly one source: CSV and a finished query's id together, or
    neither, is refused and stores nothing, while each alone builds a table holding its rows.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lkboth-")
    prefix = ctx.unique_name("sim2real_lkboth_").replace("-", "_")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_ignore_missing(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="hosts")
    hosts = {"web-1": "west", "web-2": "east"}
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="hosts", logEvents=[
        {"timestamp": now_ms + i, "message": json.dumps({"host": h, "zone": z})}
        for i, (h, z) in enumerate(sorted(hosts.items()))])
    qid = _finished_query(ctx, logs, group, (now_ms // 1000 - 300, now_ms // 1000 + 300),
                          set(hosts))

    def sweep_prefix():
        """Deletes every table under the check's prefix, refused ones included if any landed."""
        try:
            tables = logs.describe_lookup_tables(lookupTableNamePrefix=prefix)["lookupTables"]
        except ClientError as exc:
            # The listing answers not-found when no table carries the prefix.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return
        for table in tables:
            logs.delete_lookup_table(lookupTableArn=table["lookupTableArn"])

    ctx.on_cleanup(sweep_prefix)

    both = _code_and_message(lambda: logs.create_lookup_table(
        lookupTableName=f"{prefix}_both", tableBody=_UPLOADED, queryId=qid))
    assert both == ("InvalidParameterException", _ONE_SOURCE), f"CSV plus a query id was answered {both!r}"

    neither = _code_and_message(lambda: logs.create_lookup_table(lookupTableName=f"{prefix}_none"))
    assert neither == ("InvalidParameterException", _ONE_SOURCE), (
        f"a create with no source was answered {neither!r}")

    body_arn = logs.create_lookup_table(lookupTableName=f"{prefix}_csv",
                                        tableBody=_UPLOADED)["lookupTableArn"]
    uploaded = logs.get_lookup_table(lookupTableArn=body_arn)["tableBody"]
    assert uploaded == _UPLOADED, f"the uploaded table reads back as {uploaded!r}"

    query_arn = logs.create_lookup_table(lookupTableName=f"{prefix}_query",
                                         queryId=qid)["lookupTableArn"]
    built = list(csv.DictReader(io.StringIO(
        logs.get_lookup_table(lookupTableArn=query_arn)["tableBody"])))
    pairs = {(r.get("host"), r.get("zone")) for r in built}
    assert pairs == set(hosts.items()), f"the query-built table holds {sorted(pairs)!r}"

    names = _names_until(ctx, logs, prefix, {f"{prefix}_csv", f"{prefix}_query"})
    assert names == {f"{prefix}_csv", f"{prefix}_query"}, f"tables under the prefix: {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
