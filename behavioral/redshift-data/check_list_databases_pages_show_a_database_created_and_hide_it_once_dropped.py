"""list-databases-pages-show-a-database-created-and-hide-it-once-dropped."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-databases-pages-show-a-database-created-and-hide-it-once-dropped"
GROUP = "data-plane"
SERVICES = ["redshift-data"]

DB = "dev"


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A database made by CREATE DATABASE appears exactly once across one-per-page ListDatabases
    pages right after it is created, and is gone from those pages once DROP DATABASE finished.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_ListDatabases.html
    """
    wg = _serverless_target(ctx)
    rd = ctx.client("redshift-data")
    extra = ctx.unique_name("sim2real_db_").replace("-", "_")

    before, _ = _all_databases(rd, wg)
    assert DB in before, f"{DB!r} missing from ListDatabases pages {before!r}"
    assert extra not in before, f"{extra!r} listed before it was created: {before!r}"

    _run_sql(rd, wg, f"CREATE DATABASE {extra}")
    ctx.on_cleanup(lambda d=extra: _drop_database(rd, wg, d))
    after, widest = _all_databases(rd, wg)
    assert after.count(extra) == 1, f"{extra!r} listed {after.count(extra)} times in {after!r}"
    assert len(after) == len(set(after)), f"a database repeats across pages: {after!r}"
    assert widest == 1, f"a MaxResults=1 page held {widest} databases"
    assert set(after) == set(before) | {extra}, f"listed {after!r}, expected {before!r} plus the new one"

    _run_sql(rd, wg, f"DROP DATABASE {extra}")
    final, _ = _all_databases(rd, wg)
    assert extra not in final, f"{extra!r} still listed after DROP DATABASE: {final!r}"
    assert set(final) == set(before), f"after the drop listed {final!r}, expected {before!r}"


def _all_databases(rd, wg):
    """Database names across MaxResults=1 pages, in page order, and the largest page's size."""
    names, token, widest = [], None, 0
    while True:
        page = rd.list_databases(WorkgroupName=wg, Database=DB, MaxResults=1,
                                 **({"NextToken": token} if token else {}))
        widest = max(widest, len(page["Databases"]))
        names.extend(page["Databases"])
        token = page.get("NextToken")
        if not token:
            return names, widest


def _drop_database(rd, wg, name):
    """Drop ``name`` unless the check already dropped it."""
    if name in _all_databases(rd, wg)[0]:
        _run_sql(rd, wg, f"DROP DATABASE {name}")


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
