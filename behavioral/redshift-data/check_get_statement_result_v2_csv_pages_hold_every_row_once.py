"""get-statement-result-v2-csv-pages-hold-every-row-once."""
from __future__ import annotations

import csv
import io
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-statement-result-v2-csv-pages-hold-every-row-once"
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
    ns = ctx.unique_name("sim2real-gp-ns-")
    wg = ctx.unique_name("sim2real-gp-wg-")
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CSV result too large for one GetStatementResultV2 response is paged by NextToken until a
    page carries none, and the pages together hold every row exactly once with its payload intact.
    """
    wg = _serverless_target(ctx)
    rd = ctx.client("redshift-data")
    digits = ctx.unique_name("dg_").replace("-", "_")
    wide = ctx.unique_name("wd_").replace("-", "_")
    _run_sql(ctx, rd, wg, f"CREATE TABLE {digits} (n INT); INSERT INTO {digits} VALUES "
             + ",".join(f"({i})" for i in range(10)))
    # About 40 MB of CSV: 10,000 rows of a 4,000-character payload derived from the row id.
    _run_sql(ctx, rd, wg, (
        f"CREATE TABLE {wide} AS SELECT a.n * 1000 + b.n * 100 + c.n * 10 + d.n AS id, "
        f"REPEAT(LPAD((a.n * 1000 + b.n * 100 + c.n * 10 + d.n)::VARCHAR, 8, '0'), 500) AS body "
        f"FROM {digits} a CROSS JOIN {digits} b CROSS JOIN {digits} c CROSS JOIN {digits} d"
    ))

    sid = rd.execute_statement(WorkgroupName=wg, Database="dev", ResultFormat="CSV",
                               Sql=f"SELECT id, body FROM {wide} ORDER BY id")["Id"]
    final = _settle(ctx, lambda: rd.describe_statement(Id=sid),
                    lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                    "wide CSV select", budget_s=300)
    assert final["Status"] == "FINISHED", (
        f"wide select ended {final['Status']}: {final.get('Error')!r}"
    )

    chunks, totals, pages, token = [], set(), 0, None
    while True:
        page = rd.get_statement_result_v2(Id=sid, **({"NextToken": token} if token else {}))
        pages += 1
        totals.add(page["TotalNumRows"])
        chunks += [r["CSVRecords"] for r in page["Records"]]
        token = page.get("NextToken")
        if not token:
            break
        assert pages < 30, f"still issuing NextToken after {pages} pages"

    rows = list(csv.reader(io.StringIO("".join(chunks))))
    headers = [i for i, r in enumerate(rows) if r == ["id", "body"]]
    assert headers == [0], f"the column header row sat at positions {headers!r} of {len(rows)} rows"
    rows = rows[1:]
    ids = [int(r[0]) for r in rows]
    assert totals == {10000}, f"TotalNumRows across pages was {sorted(totals)!r}, expected 10000"
    assert ids == list(range(10000)), (
        f"{len(ids)} rows came back, first {ids[:3]!r} last {ids[-3:]!r}; "
        "expected 0..9999 once each"
    )
    bad = [r[0] for r in rows if r[1] != r[0].zfill(8) * 500]
    assert not bad, f"{len(bad)} rows lost their payload, first ids {bad[:5]!r}"
    # Each response carries at most 15 MB, so about 40 MB of CSV spans at least three pages.
    assert pages >= 3, f"about 40 MB of CSV came back in {pages} page(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
