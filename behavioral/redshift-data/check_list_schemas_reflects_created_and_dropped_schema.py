"""list-schemas-reflects-created-and-dropped-schema."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schemas-reflects-created-and-dropped-schema"
GROUP = "pagination"
SERVICES = ["redshift-data"]

_WORKGROUP_WAIT_S = 900.0
_STATEMENT_WAIT_S = 120.0
_DATABASE = "dev"
_FINAL = ("FINISHED", "FAILED", "ABORTED")


def _until(read, done, what, budget_s, pause_s=2.0):
    """Re-read until ``done`` holds; raise naming the last value once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause_s)


def _status_or_none(get, key):
    """The resource's status, or None once the service reports it not found."""
    try:
        return get()[key]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _retry_conflict(call):
    """Run ``call``, waiting out a ConflictException while the resource settles (bounded)."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return None
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    return None


def _serverless_target(ctx) -> str:
    """A namespace and an 8-RPU workgroup of the check's own, torn down after use."""
    rss = ctx.client("redshift-serverless")
    namespace = ctx.unique_name()
    workgroup = ctx.unique_name()

    rss.create_namespace(namespaceName=namespace, dbName=_DATABASE)

    def _drop_namespace(ns=namespace):
        _retry_conflict(lambda: rss.delete_namespace(namespaceName=ns))
        _until(lambda: _status_or_none(lambda: rss.get_namespace(namespaceName=ns), "namespace"),
               lambda s: s is None, f"namespace {ns} deletion", _WORKGROUP_WAIT_S, 5.0)

    ctx.on_cleanup(_drop_namespace)

    rss.create_workgroup(workgroupName=workgroup, namespaceName=namespace, baseCapacity=8,
                         subnetIds=ctx.network().subnet_ids)

    def _drop_workgroup(wg=workgroup):
        _retry_conflict(lambda: rss.delete_workgroup(workgroupName=wg))
        _until(lambda: _status_or_none(lambda: rss.get_workgroup(workgroupName=wg), "workgroup"),
               lambda s: s is None, f"workgroup {wg} deletion", _WORKGROUP_WAIT_S, 5.0)

    ctx.on_cleanup(_drop_workgroup)
    _until(lambda: _status_or_none(lambda: rss.get_workgroup(workgroupName=workgroup), "workgroup"),
           lambda s: s == "AVAILABLE", f"workgroup {workgroup} AVAILABLE", _WORKGROUP_WAIT_S, 5.0)
    return workgroup


def _run_sql(rd, workgroup, sql, **extra):
    """Run one statement on the workgroup and return its start response once it FINISHED."""
    started = rd.execute_statement(WorkgroupName=workgroup, Database=_DATABASE, Sql=sql, **extra)
    final = _until(lambda: rd.describe_statement(Id=started["Id"]), lambda d: d["Status"] in _FINAL,
                   f"statement {sql!r} reaching a final status", _STATEMENT_WAIT_S, 1.0)
    assert final["Status"] == "FINISHED", (
        f"{sql!r} ended {final['Status']!r} with error {final.get('Error')!r}, expected FINISHED"
    )
    return started


def _listed(rd, workgroup):
    """(schema names, page sizes) of the ListSchemas walk at two per page, following NextToken."""
    names, sizes, token = [], [], None
    for _ in range(30):
        extra = {"NextToken": token} if token else {}
        answer = rd.list_schemas(WorkgroupName=workgroup, Database=_DATABASE, MaxResults=2, **extra)
        names += answer["Schemas"]
        sizes.append(len(answer["Schemas"]))
        token = answer.get("NextToken")
        if not token:
            return names, sizes
    raise AssertionError(f"ListSchemas still issued a NextToken after 30 pages; names {names!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A schema created by SQL appears once in the paged ListSchemas walk, and after DROP SCHEMA it
    leaves the listing while a sibling schema stays.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_ListSchemas.html
    """
    rd = ctx.client("redshift-data")
    workgroup = _serverless_target(ctx)
    kept = ctx.unique_name("kept_")
    dropped = ctx.unique_name("gone_")
    for name in (kept, dropped):
        _run_sql(rd, workgroup, f"CREATE SCHEMA {name}")

    names, sizes = _until(lambda: _listed(rd, workgroup), lambda w: {kept, dropped} <= set(w[0]),
                          "both created schemas listed", 40.0)
    assert all(n <= 2 for n in sizes) and len(sizes) > 1, (
        f"a MaxResults=2 walk of at least three schemas returned pages of {sizes!r}"
    )
    assert names.count(kept) == 1 and names.count(dropped) == 1, (
        f"created schemas listed kept x{names.count(kept)}, dropped x{names.count(dropped)}"
    )
    assert len(names) == len(set(names)), f"the paged walk repeated a schema: {names!r}"
    assert "public" in names, f"the default schema public is missing from {names!r}"

    _run_sql(rd, workgroup, f"DROP SCHEMA {dropped}")
    after, _ = _until(lambda: _listed(rd, workgroup), lambda w: dropped not in w[0],
                      "the dropped schema leaving the listing", 40.0)
    assert kept in after and "public" in after, (
        f"after the drop the walk lists kept={kept in after}, public={'public' in after}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
