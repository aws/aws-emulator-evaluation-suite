"""list-statements-lists-a-batch-and-a-single-statement-just-run-with-their-own-sql."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-statements-lists-a-batch-and-a-single-statement-just-run-with-their-own-sql"
GROUP = "pagination"
SERVICES = ["redshift-data"]

_DB = "dev"
_ENDED = ("FINISHED", "FAILED", "ABORTED")
_WORKGROUP_WAIT_S = 900.0
_UUID = re.compile(r"[a-z0-9]{8}(-[a-z0-9]{4}){3}-[a-z0-9]{12}")
_BATCH_SQL = ["SELECT 11 AS eleven", "SELECT 'twelve' AS twelve"]
_SINGLE_SQL = "SELECT CAST(:wanted AS INT) * 2 AS doubled"


def _wait_for(read, ok, label, limit_s, gap_s=2.0):
    """Repeat ``read`` until ``ok`` accepts its value; raise with the last value past ``limit_s``."""
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last value {value!r}")
        time.sleep(gap_s)


def _state(read, key):
    """``status`` of a serverless namespace or workgroup, or ``"GONE"`` once it is not found."""
    try:
        return read()[key]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_until_gone(delete, read, key, label):
    """Delete once the resource accepts it (bounded ConflictException backoff), then await GONE."""
    pause = 2.0
    for attempt in range(8):
        if _state(read, key) == "GONE":
            return
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    _wait_for(lambda: _state(read, key), lambda s: s == "GONE", f"{label} deleted", _WORKGROUP_WAIT_S, 5.0)


def _own_workgroup(ctx) -> str:
    """Create a namespace and an 8-RPU workgroup for this check alone; return the workgroup name."""
    rss = ctx.client("redshift-serverless")
    ns_name = ctx.unique_name("sim2real-lsq-ns-")
    wg_name = ctx.unique_name("sim2real-lsq-wg-")
    label = [{"key": "sim2real", "value": CHECK}]
    rss.create_namespace(namespaceName=ns_name, dbName=_DB, tags=label)
    ctx.on_cleanup(lambda n=ns_name: _delete_until_gone(
        lambda: rss.delete_namespace(namespaceName=n),
        lambda: rss.get_namespace(namespaceName=n), "namespace", f"namespace {n}"))
    _wait_for(lambda: _state(lambda: rss.get_namespace(namespaceName=ns_name), "namespace"),
              lambda s: s == "AVAILABLE", "namespace AVAILABLE", 300.0)
    rss.create_workgroup(workgroupName=wg_name, namespaceName=ns_name, baseCapacity=8,
                         subnetIds=ctx.network().subnet_ids, tags=label)
    ctx.on_cleanup(lambda n=wg_name: _delete_until_gone(
        lambda: rss.delete_workgroup(workgroupName=n),
        lambda: rss.get_workgroup(workgroupName=n), "workgroup", f"workgroup {n}"))
    _wait_for(lambda: _state(lambda: rss.get_workgroup(workgroupName=wg_name), "workgroup"),
              lambda s: s == "AVAILABLE", "workgroup AVAILABLE", _WORKGROUP_WAIT_S, 5.0)
    return wg_name


def _finished(rd, sid):
    """DescribeStatement of ``sid`` once it ended; anything but FINISHED fails with its error."""
    done = _wait_for(lambda: rd.describe_statement(Id=sid), lambda d: d["Status"] in _ENDED,
                     f"statement {sid[:8]}... ending", 180.0, 1.0)
    assert done["Status"] == "FINISHED", (
        f"statement ended {done['Status']!r} with error {done.get('Error')!r}, expected FINISHED")
    return done


def _listed(rd, prefix):
    """Every ListStatements entry whose name starts with ``prefix``, two per page."""
    entries, token = [], None
    for _ in range(20):
        page = rd.list_statements(StatementName=prefix, Status="ALL", MaxResults=2,
                                  **({"NextToken": token} if token else {}))
        entries += page["Statements"]
        token = page.get("NextToken")
        if not token:
            return entries
    raise AssertionError(f"ListStatements kept issuing a NextToken after 20 pages: {entries!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListStatements lists a batch and a single statement run just before, each with its own SQL:
    the batch flagged with its statements joined in order, the single one with its parameters.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_ListStatements.html
    """
    rd = ctx.client("redshift-data")
    wg = _own_workgroup(ctx)
    prefix = ctx.unique_name("sim2real-lsq-")
    single_name, batch_name = f"{prefix}-single", f"{prefix}-batch"

    single_id = rd.execute_statement(
        WorkgroupName=wg, Database=_DB, Sql=_SINGLE_SQL, StatementName=single_name,
        Parameters=[{"name": "wanted", "value": "21"}], ResultFormat="CSV")["Id"]
    assert _UUID.fullmatch(single_id), f"ExecuteStatement Id {single_id!r} is not a UUID"
    batch_id = rd.batch_execute_statement(
        WorkgroupName=wg, Database=_DB, Sqls=_BATCH_SQL, StatementName=batch_name)["Id"]
    assert _UUID.fullmatch(batch_id), f"BatchExecuteStatement Id {batch_id!r} is not a UUID"
    described = {single_id: _finished(rd, single_id), batch_id: _finished(rd, batch_id)}

    entries = _wait_for(lambda: _listed(rd, prefix),
                        lambda es: {e["Id"] for e in es} >= set(described),
                        "both statements listed under their name prefix", 60.0)
    by_id = {e["Id"]: e for e in entries}
    assert sorted(e["Id"] for e in entries) == sorted(described), (
        f"the prefix listed {len(entries)} entries, expected exactly the 2 statements run; "
        f"names {[e.get('StatementName') for e in entries]!r}")

    single, batch = by_id[single_id], by_id[batch_id]
    # A false IsBatchStatement may be left out of the entry, which reads as false.
    assert (single["StatementName"], single["Status"], single.get("IsBatchStatement", False)) == (
        single_name, "FINISHED", False), f"single statement listed as {single!r}"
    assert single["QueryString"] == _SINGLE_SQL, f"single QueryString {single['QueryString']!r}"
    assert single["QueryParameters"] == [{"name": "wanted", "value": "21"}], (
        f"single QueryParameters {single.get('QueryParameters')!r}")
    # The listing reports the CSV format the statement was started with in lower case.
    assert single["ResultFormat"] == "csv", f"single ResultFormat {single.get('ResultFormat')!r}"

    assert (batch["StatementName"], batch["Status"], batch["IsBatchStatement"]) == (
        batch_name, "FINISHED", True), f"batch statement listed as {batch!r}"
    # A batch entry carries its statements' SQL run together, in order, in QueryString.
    assert batch["QueryString"] == "".join(_BATCH_SQL), (
        f"batch QueryString {batch['QueryString']!r}, expected {''.join(_BATCH_SQL)!r}")
    subs = [s["QueryString"] for s in described[batch_id]["SubStatements"]]
    assert subs == _BATCH_SQL, f"DescribeStatement sub-statement SQL {subs!r}"

    for sid, entry in by_id.items():
        detail = described[sid]
        assert entry["CreatedAt"] == detail["CreatedAt"], (
            f"listed CreatedAt {entry['CreatedAt']!r} != described {detail['CreatedAt']!r}")
        assert entry["CreatedAt"] <= entry["UpdatedAt"], (
            f"listed UpdatedAt {entry['UpdatedAt']!r} precedes CreatedAt {entry['CreatedAt']!r}")

    rows = rd.get_statement_result_v2(Id=single_id)["Records"]
    text = "".join(r["CSVRecords"] for r in rows)
    assert text.split("\r\n")[:2] == ["doubled", "42"], (
        f"the listed single statement's CSV result was {text!r}, expected doubled then 42")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
