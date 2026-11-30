"""get-query-results-pages-header-then-rows-in-order-by-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-query-results-pages-header-then-rows-in-order-by-order"
GROUP = "pagination"
SERVICES = ["athena"]

# Seven rows written by the query itself, read back newest-number first.
_SQL = (
    "SELECT n, concat('row-', CAST(n AS varchar)) AS label "
    "FROM UNNEST(sequence(1, 7)) AS t(n) ORDER BY n DESC"
)
_PAGE = 3


def _drop_bucket(s3, bucket):
    """Empty and delete the results bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} result object(s) were not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _wait_query(athena, qid, ctx):
    """Poll the execution until it reaches a terminal state and return that state."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(180.0, (left - 30.0) if left else 180.0)
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {status['State']!r} past its wait")
        time.sleep(1.0)


def _cells(row):
    return [d.get("VarCharValue") for d in row["Data"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paged GetQueryResults yields the column header row first, then every row in the query's
    ORDER BY order exactly once, matching an unpaged read, and its last page carries no NextToken.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_GetQueryResults.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-athena-pages-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-athena-pages-wg-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real paged result order",
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/out/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    qid = athena.start_query_execution(QueryString=_SQL, WorkGroup=workgroup)["QueryExecutionId"]
    status = _wait_query(athena, qid, ctx)
    assert status["State"] == "SUCCEEDED", f"query ended {status!r}"

    pages = []
    token = None
    while True:
        kwargs = {"QueryExecutionId": qid, "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        page = athena.get_query_results(**kwargs)
        rows = page["ResultSet"]["Rows"]
        assert 0 < len(rows) <= _PAGE, f"page {len(pages)} held {len(rows)} rows with MaxResults={_PAGE}"
        pages.append([_cells(r) for r in rows])
        token = page.get("NextToken")
        if not token:
            break
        assert len(pages) < 10, f"pagination did not end after {len(pages)} pages"

    expected = [["n", "label"]] + [[str(n), f"row-{n}"] for n in range(7, 0, -1)]
    paged = [row for page in pages for row in page]
    assert paged == expected, f"paged rows {paged!r}, expected header then 7..1 {expected!r}"
    assert len(pages) == 3, f"8 rows at {_PAGE} per page came back in {len(pages)} pages: {pages!r}"

    whole = athena.get_query_results(QueryExecutionId=qid, MaxResults=1000)
    assert "NextToken" not in whole, "an 8-row result read at 1000 still issued a NextToken"
    unpaged = [_cells(r) for r in whole["ResultSet"]["Rows"]]
    assert unpaged == paged, f"unpaged read {unpaged!r} differs from the paged read {paged!r}"

    columns = [c["Name"] for c in whole["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]]
    assert columns == ["n", "label"], f"ColumnInfo names were {columns!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
