"""list-tables-unissued-next-token-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-tables-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["redshift-data"]

_FORGED_TOKEN = "page-two-of-nothing"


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
    ns = ctx.unique_name("sim2real-lt-ns-")
    wg = ctx.unique_name("sim2real-lt-wg-")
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


def _run_sql(ctx, rd, wg, sql):
    sid = rd.execute_statement(WorkgroupName=wg, Database="dev", Sql=sql)["Id"]
    final = _settle(ctx, lambda: rd.describe_statement(Id=sid),
                    lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                    f"statement {sql[:40]!r}", budget_s=240)
    assert final["Status"] == "FINISHED", (
        f"{sql[:60]!r} ended {final['Status']}: {final.get('Error')!r}"
    )


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListTables pages a schema with the NextToken it issued, and refuses a token it never issued
    with a ValidationException while the issued token keeps working.
    """
    wg = _serverless_target(ctx)
    rd = ctx.client("redshift-data")
    schema = ctx.unique_name("sch_").replace("-", "_")
    names = [f"t_{i}" for i in range(3)]
    ctx.on_cleanup(lambda: _cancel_unfinished(rd, wg))
    _run_sql(ctx, rd, wg, f"CREATE SCHEMA {schema}; " + " ".join(
        f"CREATE TABLE {schema}.{n} (k INT);" for n in names))

    listing = dict(WorkgroupName=wg, Database="dev", SchemaPattern=schema, MaxResults=1)
    first = rd.list_tables(**listing)
    token = first.get("NextToken")
    assert token, f"a one-per-page listing of three tables issued no NextToken: {first!r}"

    code, message = _refusal(lambda: rd.list_tables(**listing, NextToken=_FORGED_TOKEN))
    assert (code, message) == ("ValidationException", "Invalid pagination token provided."), (
        f"an unissued NextToken was refused with {(code, message)!r}"
    )

    seen = [t["name"] for t in first["Tables"]]
    while token:
        page = rd.list_tables(**listing, NextToken=token)
        assert len(page["Tables"]) <= 1, f"MaxResults=1 page held {page['Tables']!r}"
        seen += [t["name"] for t in page["Tables"]]
        token = page.get("NextToken")
    assert sorted(seen) == names, (
        f"paging the schema yielded {seen!r}, expected each of {names!r} once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
