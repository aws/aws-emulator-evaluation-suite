"""duckdb-every-value-is-a-string-across-header-counted-pages."""
from __future__ import annotations

from decimal import Decimal
import re
import time

from behavioral_harness import tags

CHECK = "duckdb-every-value-is-a-string-across-header-counted-pages"
GROUP = "query-results"
SERVICES = ["athena"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_ROWS = 5
_PAGE = 2
_SQL = (
    "SELECT CAST(i AS INTEGER) AS n, "
    "CAST(i * 1.25 AS DECIMAL(10,2)) AS price, "
    "i % 2 = 0 AS even, "
    "CASE WHEN i = 3 THEN NULL ELSE CAST(i * 10 AS INTEGER) END AS tens, "
    "CASE i WHEN 1 THEN 'NaN'::DOUBLE WHEN 2 THEN 'Infinity'::DOUBLE "
    "WHEN 3 THEN '-Infinity'::DOUBLE ELSE i / 4 END AS ratio "
    f"FROM range(1, {_ROWS + 1}) AS t(i) ORDER BY i"
)
_COLUMNS = [("n", "INTEGER"), ("price", "DECIMAL(10,2)"), ("even", "BOOLEAN"),
            ("tens", "INTEGER"), ("ratio", "DOUBLE")]


def _expected_row(i: int) -> list[str | None]:
    """The text of each column for row ``i``, computed here; None is a NULL."""
    price = (Decimal(i) * Decimal("1.25")).quantize(Decimal("0.01"))
    ratio = {1: "nan", 2: "inf", 3: "-inf"}.get(i, repr(i / 4))
    return [str(i), str(price), "true" if i % 2 == 0 else "false",
            None if i == 3 else str(i * 10), ratio]


def _finished(ctx, athena, qid: str) -> dict:
    """GetQueryExecution polled until the query leaves QUEUED and RUNNING."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {execution['Status']['State']!r} after {budget:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a DuckDB workgroup, GetQueryResults returns every INTEGER, DECIMAL, BOOLEAN and DOUBLE
    value as a string in VarCharValue, a NULL as an empty Datum, and the header row counts
    toward MaxResults on the first page.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/duckdb-query-results-read.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-duck-pages-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"EngineVersion": {"SelectedEngineVersion": "DuckDB"},
                       "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    qid = athena.start_query_execution(QueryString=_SQL, WorkGroup=workgroup)["QueryExecutionId"]
    assert isinstance(qid, str) and _QUERY_ID.fullmatch(qid), (
        f"QueryExecutionId {qid!r} is not a lowercase UUID"
    )
    execution = _finished(ctx, athena, qid)
    assert execution["Status"]["State"] == "SUCCEEDED", (
        f"the query ended {execution['Status']!r}, expected SUCCEEDED"
    )

    pages, token = [], None
    while len(pages) <= _ROWS + 1:
        page = athena.get_query_results(
            QueryExecutionId=qid, MaxResults=_PAGE, **({"NextToken": token} if token else {})
        )
        pages.append(page)
        token = page.get("NextToken")
        if token is None:
            break
        assert isinstance(token, str) and 1 <= len(token) <= 1024, (
            f"page {len(pages)} carried NextToken {type(token).__name__} of length "
            f"{len(token) if isinstance(token, str) else 'n/a'}, expected a string of 1..1024 chars"
        )
    assert token is None, f"still a NextToken after {len(pages)} pages of {_PAGE} rows"

    sizes = [len(p["ResultSet"]["Rows"]) for p in pages]
    assert all(s <= _PAGE for s in sizes), f"page sizes {sizes!r} exceed MaxResults {_PAGE}"
    first = pages[0]["ResultSet"]["Rows"]
    assert len(first) == _PAGE, f"the first page held {len(first)} rows, expected {_PAGE}"
    header = [d.get("VarCharValue") for d in first[0]["Data"]]
    assert header == [name for name, _ in _COLUMNS], f"the first row was {header!r}"

    info = pages[0]["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
    types = [(c["Name"], c["Type"]) for c in info]
    assert types == _COLUMNS, f"column names and types were {types!r}, expected {_COLUMNS!r}"

    data = [row["Data"] for p in pages for row in p["ResultSet"]["Rows"]][1:]
    assert sum(sizes) == _ROWS + 1, f"pages {sizes!r} hold {sum(sizes)} rows, expected header + {_ROWS}"
    keys = {k for datums in data for d in datums for k in d}
    assert keys == {"VarCharValue"}, f"Datum fields seen: {sorted(keys)!r}, expected only VarCharValue"
    for i, datums in enumerate(data, start=1):
        want = [{} if text is None else {"VarCharValue": text} for text in _expected_row(i)]
        assert datums == want, f"row {i}: expected {want!r}, got {datums!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
