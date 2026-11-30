"""list-sessions-lists-each-session-just-opened."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-sessions-lists-each-session-just-opened"
GROUP = "pagination"
SERVICES = ["redshift-data"]


def _settle(ctx, read, done, what, *, budget_s):
    """Re-read until ``done(value)``; raise naming the last value when the bound runs out."""
    left = ctx.time_left()
    bound = budget_s if left is None else min(budget_s, max(left - 240, 30))
    deadline = time.monotonic() + bound
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _absent_ok(fn, *codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _workgroup_state(rss, name):
    try:
        return rss.get_workgroup(workgroupName=name)["workgroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _namespace_state(rss, name):
    try:
        return rss.get_namespace(namespaceName=name)["namespace"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _serverless_target(ctx):
    """A namespace and an 8 RPU workgroup of the check's own, both deleted at the end."""
    rss = ctx.client("redshift-serverless")
    ns = ctx.unique_name("sim2real-ls-ns-")
    wg = ctx.unique_name("sim2real-ls-wg-")
    tag = [{"key": "sim2real", "value": CHECK}]

    rss.create_namespace(namespaceName=ns, dbName="dev", tags=tag)

    def _drop_namespace():
        # The namespace refuses deletion while it finishes work its workgroup's removal started.
        for attempt in range(10):
            try:
                rss.delete_namespace(namespaceName=ns)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or attempt == 9:
                    raise
                time.sleep(min(2.0 * 1.6**attempt, 30.0))
        _settle(ctx, lambda: _namespace_state(rss, ns), lambda s: s == "GONE",
                "namespace deletion", budget_s=600)

    ctx.on_cleanup(_drop_namespace)
    _settle(ctx, lambda: _namespace_state(rss, ns), lambda s: s == "AVAILABLE",
            "namespace availability", budget_s=300)

    rss.create_workgroup(workgroupName=wg, namespaceName=ns, baseCapacity=8,
                         subnetIds=ctx.network().subnet_ids, tags=tag)

    def _drop_workgroup():
        _absent_ok(lambda: rss.delete_workgroup(workgroupName=wg), "ResourceNotFoundException")
        _settle(ctx, lambda: _workgroup_state(rss, wg), lambda s: s == "GONE",
                "workgroup deletion", budget_s=600)

    ctx.on_cleanup(_drop_workgroup)
    _settle(ctx, lambda: _workgroup_state(rss, wg), lambda s: s == "AVAILABLE",
            "workgroup availability", budget_s=900)
    return wg


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two sessions opened with SessionKeepAliveSeconds are each listed exactly once by ListSessions
    on their workgroup, paged one at a time, as AVAILABLE with their keep-alive and database.
    """
    wg = _serverless_target(ctx)
    rd = ctx.client("redshift-data")
    opened = []
    for keep in (300, 420):
        out = rd.execute_statement(WorkgroupName=wg, Database="dev", Sql="SELECT 1",
                                   SessionKeepAliveSeconds=keep)
        assert out.get("SessionId"), f"a keep-alive statement returned no SessionId: {out!r}"
        _settle(ctx, lambda sid=out["Id"]: rd.describe_statement(Id=sid)["Status"],
                lambda s: s in ("FINISHED", "FAILED", "ABORTED"), "keep-alive select", budget_s=240)
        opened.append((out["SessionId"], keep))
    assert opened[0][0] != opened[1][0], (
        f"two keep-alive statements shared session {opened[0][0]!r}"
    )

    def _listed():
        found, token = [], None
        while True:
            page = rd.list_sessions(WorkgroupName=wg, MaxResults=1,
                                    **({"NextToken": token} if token else {}))
            assert len(page["Sessions"]) <= 1, f"MaxResults=1 page held {page['Sessions']!r}"
            found += page["Sessions"]
            token = page.get("NextToken")
            if not token:
                return found

    want = {sid for sid, _ in opened}
    listed = _settle(ctx, _listed,
                     lambda got: {s["SessionId"] for s in got} == want
                     and all(s["Status"] == "AVAILABLE" for s in got),
                     "both sessions listed as AVAILABLE", budget_s=120)
    ids = [s["SessionId"] for s in listed]
    assert sorted(ids) == sorted(want), f"the workgroup's sessions were listed as {ids!r}"
    by_id = {s["SessionId"]: s for s in listed}
    for sid, keep in opened:
        got = by_id[sid]
        assert (got["Database"], got["WorkgroupName"]) == ("dev", wg), (
            f"session listed with database {got.get('Database')!r} on {got.get('WorkgroupName')!r}"
        )
        assert got["SessionAliveSeconds"] == keep, (
            f"session kept alive {keep}s was listed with {got.get('SessionAliveSeconds')!r}"
        )
        alone = rd.list_sessions(SessionId=sid)["Sessions"]
        assert [s["SessionId"] for s in alone] == [sid], f"SessionId filter returned {alone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
