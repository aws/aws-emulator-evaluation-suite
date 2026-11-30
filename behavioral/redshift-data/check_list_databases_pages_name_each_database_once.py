"""list-databases-pages-name-each-database-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-databases-pages-name-each-database-once"
GROUP = "data-plane"
SERVICES = ["redshift-data"]

_DONE = ("FINISHED", "FAILED", "ABORTED")


def _wait_for(read, done, *, budget_s, pause_s, what):
    """Read, backing off from ``pause_s`` to 15 s, until ``done(value)``; raise at the budget's end."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause_s)
        pause_s = min(pause_s * 2, 15)


def _status_or_gone(read, key):
    """The resource's status, or None once the service answers not-found."""
    try:
        return read()[key]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _warehouse(ctx):
    """A namespace with a service-managed admin secret, and a minimal workgroup serving it."""
    rss = ctx.client("redshift-serverless")
    ns = ctx.unique_name("sim2real-ldp-ns-")
    wg = ctx.unique_name("sim2real-ldp-wg-")
    label = [{"key": "sim2real", "value": CHECK}]

    rss.create_namespace(
        namespaceName=ns, dbName="dev", adminUsername="pageadmin",
        manageAdminPassword=True, tags=label,
    )

    def drop_namespace():
        # Right after its workgroup is gone the namespace can still report an operation running.
        for attempt in range(10):
            try:
                rss.delete_namespace(namespaceName=ns)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    break
                if code != "ConflictException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 30))
        _wait_for(lambda: _status_or_gone(lambda: rss.get_namespace(namespaceName=ns), "namespace"),
                  lambda s: s is None, budget_s=420, pause_s=2, what=f"namespace {ns} deleted")

    ctx.on_cleanup(drop_namespace)
    _wait_for(lambda: _status_or_gone(lambda: rss.get_namespace(namespaceName=ns), "namespace"),
              lambda s: s == "AVAILABLE", budget_s=300, pause_s=2, what=f"namespace {ns} AVAILABLE")

    rss.create_workgroup(
        workgroupName=wg, namespaceName=ns, baseCapacity=8, publiclyAccessible=False,
        subnetIds=ctx.network().subnet_ids, tags=label,
    )

    def drop_workgroup():
        try:
            rss.delete_workgroup(workgroupName=wg)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        # The namespace delete is refused while its workgroup still exists.
        _wait_for(lambda: _status_or_gone(lambda: rss.get_workgroup(workgroupName=wg), "workgroup"),
                  lambda s: s is None, budget_s=420, pause_s=2, what=f"workgroup {wg} deleted")

    ctx.on_cleanup(drop_workgroup)
    _wait_for(lambda: _status_or_gone(lambda: rss.get_workgroup(workgroupName=wg), "workgroup"),
              lambda s: s == "AVAILABLE", budget_s=1200, pause_s=2, what=f"workgroup {wg} AVAILABLE")

    secret = rss.get_namespace(namespaceName=ns)["namespace"]["adminPasswordSecretArn"]
    return {"WorkgroupName": wg, "Database": "dev", "SecretArn": secret}


def _sql(rd, target, sql):
    """Run one statement and return its terminal description."""
    sid = rd.execute_statement(Sql=sql, **target)["Id"]
    return _wait_for(lambda: rd.describe_statement(Id=sid), lambda d: d["Status"] in _DONE,
                     budget_s=180, pause_s=1, what=f"terminal status of {sql!r}")


def _pages(rd, target, max_results):
    """Every ListDatabases page in order, following NextToken until a page carries none."""
    pages, token = [], None
    for _ in range(40):
        kwargs = dict(target)
        if max_results:
            kwargs["MaxResults"] = max_results
        if token:
            kwargs["NextToken"] = token
        page = rd.list_databases(**kwargs)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListDatabases at MaxResults={max_results!r} still paging after 40 pages")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListDatabases pages of MaxResults 1 and 2 name every database exactly once, matching the
    unpaged listing, and a dropped database is gone from the next paged walk."""
    rd = ctx.client("redshift-data")
    target = _warehouse(ctx)

    mine = [ctx.unique_name(f"sim2real_ldp_{n}_").replace("-", "_").lower() for n in "abc"]
    for db in mine:
        made = _sql(rd, target, f"CREATE DATABASE {db}")
        ctx.on_cleanup(lambda db=db: _drop_database(rd, target, db))
        assert made["Status"] == "FINISHED", f"CREATE DATABASE {db} ended {made['Status']!r}: {made.get('Error')!r}"

    whole = [d for p in _pages(rd, target, None) for d in p["Databases"]]
    assert len(whole) == len(set(whole)), f"the unpaged listing repeats a name: {sorted(whole)!r}"
    for db in mine + ["dev"]:
        assert db in whole, f"database {db!r} missing from the unpaged listing {sorted(whole)!r}"

    for size in (1, 2):
        pages = _pages(rd, target, size)
        oversized = [p["Databases"] for p in pages if len(p["Databases"]) > size]
        assert not oversized, f"MaxResults={size} returned larger pages {oversized!r}"
        short = [i for i, p in enumerate(pages[:-1]) if len(p["Databases"]) != size]
        assert not short, f"MaxResults={size}: non-final pages {short!r} held fewer than {size} names"
        walked = [d for p in pages for d in p["Databases"]]
        assert sorted(walked) == sorted(whole), (
            f"MaxResults={size} walk {sorted(walked)!r} differs from the unpaged listing {sorted(whole)!r}"
        )

    gone = mine[0]
    dropped = _sql(rd, target, f"DROP DATABASE {gone}")
    assert dropped["Status"] == "FINISHED", f"DROP DATABASE {gone} ended {dropped['Status']!r}: {dropped.get('Error')!r}"
    after = [d for p in _pages(rd, target, 1) for d in p["Databases"]]
    assert gone not in after, f"dropped database {gone!r} still listed: {sorted(after)!r}"
    assert sorted(after) == sorted(d for d in whole if d != gone), (
        f"after the drop the walk lists {sorted(after)!r}, expected {sorted(d for d in whole if d != gone)!r}"
    )


def _drop_database(rd, target, db):
    """Drop ``db`` if it is still listed; a drop that does not finish raises."""
    if db not in [d for p in _pages(rd, target, None) for d in p["Databases"]]:
        return
    done = _sql(rd, target, f"DROP DATABASE {db}")
    if done["Status"] != "FINISHED":
        raise AssertionError(f"DROP DATABASE {db} ended {done['Status']!r}: {done.get('Error')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
