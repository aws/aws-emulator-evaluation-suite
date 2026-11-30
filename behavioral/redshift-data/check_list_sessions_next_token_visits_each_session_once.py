"""list-sessions-next-token-visits-each-session-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-next-token-visits-each-session-once"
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


_PAGE_LIMIT = 20


def _pages(rd, workgroup):
    """Each page ListSessions returns at MaxResults=1 on ``workgroup``, until one has no token."""
    pages, token = [], None
    for _ in range(_PAGE_LIMIT):
        extra = {"NextToken": token} if token else {}
        answer = rd.list_sessions(WorkgroupName=workgroup, MaxResults=1, **extra)
        pages.append(answer["Sessions"])
        token = answer.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListSessions still issued a NextToken after {_PAGE_LIMIT} pages")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following ListSessions' NextToken one session at a time visits every open session on the
    workgroup exactly once, and the walk ends on a page with no NextToken.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_ListSessions.html
    """
    rd = ctx.client("redshift-data")
    workgroup = _serverless_target(ctx)
    opened = {
        _run_sql(rd, workgroup, "SELECT 1", SessionKeepAliveSeconds=600)["SessionId"]
        for _ in range(3)
    }
    assert len(opened) == 3, f"three statements opened {len(opened)} distinct session(s)"

    pages = _until(lambda: _pages(rd, workgroup),
                   lambda ps: opened <= {s["SessionId"] for p in ps for s in p},
                   "every opened session listed", 40.0)
    sizes = [len(p) for p in pages]
    assert all(n <= 1 for n in sizes), f"MaxResults=1 pages held {sizes!r} sessions"
    walked = [s["SessionId"] for p in pages for s in p]
    assert len(walked) == len(set(walked)), (
        f"a session appeared on more than one page: {len(walked)} entries, {len(set(walked))} ids"
    )
    assert set(walked) == opened, (
        f"the walk listed {len(set(walked))} session(s); own ones found "
        f"{len(opened & set(walked))} of 3, others {len(set(walked) - opened)}"
    )
    others = [s.get("WorkgroupName") for p in pages for s in p if s.get("WorkgroupName") != workgroup]
    assert not others, f"{len(others)} listed session(s) named another workgroup than the one paged"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
