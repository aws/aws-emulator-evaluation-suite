"""get-query-results-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-query-results-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["athena"]

_SQL = "SELECT x FROM UNNEST(ARRAY['ash', 'birch', 'cedar', 'elm', 'fir']) AS t(x) ORDER BY x"
# Well-formed by the model's length bounds, but never handed out by any GetQueryResults page.
_FORGED = "c2ltMnJlYWwtZm9yZ2VkLXBhZ2UtdG9rZW4tMDAwMQ=="


def _error(fn):
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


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


def _finished(athena, qid, ctx):
    """The terminal Status of the execution, polled under the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(180.0, (left - 30.0) if left else 180.0)
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {status['State']!r} when its wait ran out")
        time.sleep(1.0)


def _values(page):
    return [r["Data"][0].get("VarCharValue") for r in page["ResultSet"]["Rows"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetQueryResults refuses a NextToken it never issued with InvalidRequestException, and the
    token it did issue still resumes the same result where the first page stopped.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_GetQueryResults.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-athena-tok-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-athena-tok-wg-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real result token refusal",
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    qid = athena.start_query_execution(QueryString=_SQL, WorkGroup=workgroup)["QueryExecutionId"]
    status = _finished(athena, qid, ctx)
    assert status["State"] == "SUCCEEDED", f"query ended {status!r}"

    first = athena.get_query_results(QueryExecutionId=qid, MaxResults=2)
    assert _values(first) == ["x", "ash"], f"first page was {_values(first)!r}"
    issued = first.get("NextToken")
    assert issued, "a 6-row result read 2 rows at a time issued no NextToken"
    assert issued != _FORGED, "the issued token equals the forged one"

    code, message = _error(
        lambda: athena.get_query_results(QueryExecutionId=qid, MaxResults=2, NextToken=_FORGED)
    )
    assert (code, message) == ("InvalidRequestException", f"Malformed nextPageToken {_FORGED}"), (
        f"a forged NextToken was refused with {code!r}: {message!r}"
    )

    # The refusal must leave the issued token usable: it resumes right after the first page.
    second = athena.get_query_results(QueryExecutionId=qid, MaxResults=2, NextToken=issued)
    assert _values(second) == ["birch", "cedar"], f"the issued token resumed at {_values(second)!r}"
    tail, token = [], second.get("NextToken")
    for _ in range(4):
        if not token:
            break
        page = athena.get_query_results(QueryExecutionId=qid, MaxResults=2, NextToken=token)
        tail.extend(_values(page))
        token = page.get("NextToken")
    assert not token, "the result was still issuing tokens four pages past the second"
    assert tail == ["elm", "fir"], f"the pages after the second held {tail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
