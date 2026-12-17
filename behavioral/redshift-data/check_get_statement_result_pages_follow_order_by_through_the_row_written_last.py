"""get-statement-result-pages-follow-order-by-through-the-row-written-last."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-statement-result-pages-follow-order-by-through-the-row-written-last"
GROUP = "data-plane"
SERVICES = ["redshift-data"]

DATABASE = "dev"
OUTER, INNER = 240, 375
BULK = OUTER * INNER
WIDTH = 8
REPEATS = 300
ENDED = ("FINISHED", "FAILED", "ABORTED")
STATEMENT_ID = re.compile(r"[a-z0-9]{8}(-[a-z0-9]{4}){3}-[a-z0-9]{12}(:\d{0,2})?")


def _until(read, ok, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Repeat ``read()`` until ``ok`` accepts its value; raise with the last value at ``budget_s``."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last saw {value!r}")
        time.sleep(pause_s)


def _state(get, key):
    """The status a Redshift Serverless getter reports, or ``ABSENT`` once it is not found."""
    try:
        return get()[key]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _remove_workgroup(rss, name: str) -> None:
    try:
        rss.delete_workgroup(workgroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _state(lambda: rss.get_workgroup(workgroupName=name), "workgroup"),
           lambda s: s == "ABSENT", budget_s=900, what=f"workgroup {name} deleted")


def _remove_namespace(rss, name: str) -> None:
    """Delete the namespace once nothing runs on it; a ConflictException is retried with backoff."""
    pause = 2.0
    for attempt in range(9):
        status = _until(lambda: _state(lambda: rss.get_namespace(namespaceName=name), "namespace"),
                        lambda s: s in ("AVAILABLE", "ABSENT"), budget_s=300,
                        what=f"namespace {name} idle")
        if status == "ABSENT":
            return
        try:
            rss.delete_namespace(namespaceName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 8:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    _until(lambda: _state(lambda: rss.get_namespace(namespaceName=name), "namespace"),
           lambda s: s == "ABSENT", budget_s=600, what=f"namespace {name} deleted")


def _workgroup(ctx) -> str:
    """A new namespace and a base-capacity workgroup in the check's own subnets, once AVAILABLE."""
    rss = ctx.client("redshift-serverless")
    namespace = ctx.unique_name("sim2real-obns-")
    workgroup = ctx.unique_name("sim2real-obwg-")
    tag = [{"key": "sim2real", "value": CHECK}]
    rss.create_namespace(namespaceName=namespace, dbName=DATABASE, tags=tag)
    ctx.on_cleanup(lambda n=namespace: _remove_namespace(rss, n))
    _until(lambda: _state(lambda: rss.get_namespace(namespaceName=namespace), "namespace"),
           lambda s: s == "AVAILABLE", budget_s=300, what="namespace AVAILABLE")
    rss.create_workgroup(workgroupName=workgroup, namespaceName=namespace, baseCapacity=8,
                         subnetIds=ctx.network().subnet_ids, tags=tag)
    ctx.on_cleanup(lambda n=workgroup: _remove_workgroup(rss, n))
    _until(lambda: _state(lambda: rss.get_workgroup(workgroupName=workgroup), "workgroup"),
           lambda s: s == "AVAILABLE", budget_s=900, what="workgroup AVAILABLE")
    return workgroup


def _stop_unended(rd, ids) -> None:
    """Cancel any statement of this check that has not ended, so none outlives the workgroup."""
    for sid in ids:
        if rd.describe_statement(Id=sid)["Status"] in ENDED:
            continue
        try:
            rd.cancel_statement(Id=sid)
        except ClientError as exc:
            # A statement that ends between the read and the cancel is refused; re-read it.
            if rd.describe_statement(Id=sid)["Status"] not in ENDED:
                raise AssertionError(f"could not cancel a running statement: {exc}") from exc


def _pad(key: int) -> str:
    return f"{key:0{WIDTH}d}" * REPEATS


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSON result that spans several GetStatementResult pages keeps ORDER BY across every page
    boundary, starting with the row committed by the statement just before the query.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_GetStatementResult.html
    """
    wg = _workgroup(ctx)
    rd = ctx.client("redshift-data")
    table = ctx.unique_name("sim2real_ob_").replace("-", "_").lower()
    ran: list[str] = []
    ctx.on_cleanup(lambda: _stop_unended(rd, ran))

    def sql(text: str) -> str:
        sid = rd.execute_statement(WorkgroupName=wg, Database=DATABASE, Sql=text)["Id"]
        assert isinstance(sid, str) and STATEMENT_ID.fullmatch(sid), (
            f"ExecuteStatement answered an Id of {len(str(sid))} characters off the UUID form")
        assert sid not in ran, "ExecuteStatement answered an Id an earlier statement was given"
        ran.append(sid)
        done = _until(lambda: rd.describe_statement(Id=sid), lambda d: d["Status"] in ENDED,
                      budget_s=300, pause_s=1, what=f"end of {text[:50]!r}")
        assert done["Status"] == "FINISHED", f"{text[:70]!r} ended {done['Status']!r}: {done.get('Error')!r}"
        return sid

    sql(f"CREATE TABLE {table} (k INT, pad VARCHAR({WIDTH * REPEATS}))")
    sql(f"INSERT INTO {table} (k, pad) "
        f"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {INNER}) "
        f"SELECT (a.i - 1) * {INNER} + b.i, REPEAT(LPAD(((a.i - 1) * {INNER} + b.i)::VARCHAR, {WIDTH}, '0'), {REPEATS}) "
        f"FROM n a CROSS JOIN n b WHERE a.i <= {OUTER}")
    newest = BULK + 1
    sql(f"INSERT INTO {table} (k, pad) VALUES ({newest}, '{_pad(newest)}')")
    query = sql(f"SELECT k, pad FROM {table} ORDER BY k DESC")

    keys: list[int] = []
    page_ends: list[int] = []
    token = None
    tokens: list[str] = []
    while True:
        page = rd.get_statement_result(Id=query, **({"NextToken": token} if token else {}))
        if not keys:
            total = page["TotalNumRows"]
        for rec in page["Records"]:
            key, pad = rec[0]["longValue"], rec[1]["stringValue"]
            assert pad == _pad(key), f"row {key} came back with a {len(pad)}-character pad not its own"
            keys.append(key)
        page_ends.append(len(keys))
        token = page.get("NextToken")
        if not token:
            break
        assert isinstance(token, str), f"a page's NextToken was a {type(token).__name__}"
        assert token not in tokens, f"page {len(page_ends)} issued a NextToken an earlier page issued"
        tokens.append(token)
        assert len(page_ends) <= 200, f"paging did not end after {len(page_ends)} pages"

    assert total == BULK + 1, f"TotalNumRows was {total!r}, expected {BULK + 1}"
    assert keys[:1] == [newest], f"the first row was {keys[:1]!r}, expected the row written last ({newest})"
    assert len(page_ends) > 1, f"a {total}-row padded result came back in {len(page_ends)} page(s)"
    misplaced = [i for i in range(1, len(keys)) if keys[i] != keys[i - 1] - 1]
    assert not misplaced, (
        f"ORDER BY k DESC broke at {len(misplaced)} position(s), first at {misplaced[:3]!r}; "
        f"page ends {page_ends[:5]!r}")
    assert keys == list(range(newest, 0, -1)), (
        f"read {len(keys)} rows from {keys[:1]!r} to {keys[-1:]!r}, expected {newest} down to 1")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
