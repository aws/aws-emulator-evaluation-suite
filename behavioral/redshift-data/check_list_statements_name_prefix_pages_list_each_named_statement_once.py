"""list-statements-name-prefix-pages-list-each-named-statement-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-statements-name-prefix-pages-list-each-named-statement-once"
GROUP = "data-plane"
SERVICES = ["redshift-data"]

DB = "dev"


_UNFINISHED = ("SUBMITTED", "PICKED", "STARTED")


def _cancel_unfinished(rd, workgroup: str) -> None:
    """Cancel the statements this check left running on its workgroup, so none outlives it."""
    pages = rd.get_paginator("list_statements").paginate(WorkgroupName=workgroup, Status="ALL")
    for page in pages:
        for st in page.get("Statements", []):
            if st.get("Status") in _UNFINISHED:
                try:
                    rd.cancel_statement(Id=st["Id"])
                except ClientError as exc:
                    # A statement that ends between the listing and the cancel is refused
                    # ValidationException; only that one, re-read as ended, has nothing left to stop.
                    code = exc.response["Error"]["Code"]
                    if code == "ResourceNotFoundException":
                        continue
                    if code != "ValidationException":
                        raise
                    if rd.describe_statement(Id=st["Id"])["Status"] in _UNFINISHED:
                        raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Statements run just before are listed by ListStatements' case-sensitive StatementName prefix
    exactly once across one-per-page pages, and a name differing only in case is left out.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_ListStatements.html
    """
    wg = _serverless_target(ctx)
    rd = ctx.client("redshift-data")
    prefix = ctx.unique_name("sim2real-ls-")
    named = {}
    ctx.on_cleanup(lambda: _cancel_unfinished(rd, wg))
    for suffix in ("first", "second", "third"):
        named[_run_sql(rd, wg, f"SELECT '{suffix}'", StatementName=f"{prefix}-{suffix}")] = suffix
    upper = _run_sql(rd, wg, "SELECT 'upper'", StatementName=f"{prefix.upper()}-upper")

    listed = _statements(rd, prefix)
    ids = [s["Id"] for s in listed]
    assert sorted(ids) == sorted(named), (
        f"prefix listing returned {len(ids)} statement(s), expected the {len(named)} named ones; "
        f"unexpected names {[s.get('StatementName') for s in listed if s['Id'] not in named]!r}")
    assert upper not in ids, "a statement whose name differs only in case matched the prefix"
    for s in listed:
        want = f"{prefix}-{named[s['Id']]}"
        assert s["StatementName"] == want, f"StatementName {s['StatementName']!r}, expected {want!r}"
        assert s["Status"] == "FINISHED", f"{want!r} listed as {s['Status']!r}, expected 'FINISHED'"
        assert s["QueryString"] == f"SELECT '{named[s['Id']]}'", f"{want!r} QueryString {s['QueryString']!r}"

    upper_listed = [s["Id"] for s in _statements(rd, prefix.upper())]
    assert upper_listed == [upper], f"upper-case prefix listed {len(upper_listed)} statement(s), expected 1"


def _statements(rd, prefix):
    """Every statement whose name starts with ``prefix``, across MaxResults=1 pages."""
    out, token = [], None
    while True:
        page = rd.list_statements(StatementName=prefix, Status="ALL", MaxResults=1,
                                  **({"NextToken": token} if token else {}))
        out.extend(page["Statements"])
        token = page.get("NextToken")
        if not token:
            return out


def _await(read, done, *, budget_s: float, pause_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    limit = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _namespace_status(rss, name):
    try:
        return rss.get_namespace(namespaceName=name)["namespace"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _workgroup_status(rss, name):
    try:
        return rss.get_workgroup(workgroupName=name)["workgroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_namespace(rss, name):
    """Delete the namespace once it settles; a ConflictException means an operation still runs on it."""
    pause = 2.0
    for attempt in range(8):
        status = _await(lambda: _namespace_status(rss, name), lambda s: s in ("AVAILABLE", "GONE"),
                        budget_s=300, pause_s=2, what="namespace settled")
        if status == "GONE":
            return
        try:
            rss.delete_namespace(namespaceName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    _await(lambda: _namespace_status(rss, name), lambda s: s == "GONE",
           budget_s=600, pause_s=2, what="namespace deletion")


def _drop_workgroup(rss, name):
    if _workgroup_status(rss, name) == "GONE":
        return
    try:
        rss.delete_workgroup(workgroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await(lambda: _workgroup_status(rss, name), lambda s: s == "GONE",
           budget_s=600, pause_s=2, what="workgroup deletion")


def _serverless_target(ctx) -> str:
    """A fresh namespace and smallest-capacity workgroup; returns the workgroup name once AVAILABLE."""
    rss = ctx.client("redshift-serverless")
    ns = ctx.unique_name("sim2real-rdns-")
    wg = ctx.unique_name("sim2real-rdwg-")
    label = [{"key": "sim2real", "value": CHECK}]
    rss.create_namespace(namespaceName=ns, dbName=DB, tags=label)
    ctx.on_cleanup(lambda n=ns: _drop_namespace(rss, n))
    _await(lambda: _namespace_status(rss, ns), lambda s: s == "AVAILABLE",
           budget_s=300, pause_s=2, what="namespace AVAILABLE")
    rss.create_workgroup(workgroupName=wg, namespaceName=ns, baseCapacity=8,
                         subnetIds=ctx.network().subnet_ids, tags=label)
    ctx.on_cleanup(lambda n=wg: _drop_workgroup(rss, n))
    _await(lambda: _workgroup_status(rss, wg), lambda s: s == "AVAILABLE",
           budget_s=900, pause_s=2, what="workgroup AVAILABLE")
    return wg


def _run_sql(rd, wg, sql, **extra) -> str:
    """Submit ``sql`` and return its id once it FINISHED; any other end state fails with its error."""
    sid = rd.execute_statement(WorkgroupName=wg, Database=DB, Sql=sql, **extra)["Id"]
    final = _await(lambda: rd.describe_statement(Id=sid),
                   lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                   budget_s=180, pause_s=1, what=f"end state of {sql[:40]!r}")
    assert final["Status"] == "FINISHED", (
        f"{sql[:60]!r} ended {final['Status']!r}, expected 'FINISHED': {final.get('Error')!r}")
    return sid


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
