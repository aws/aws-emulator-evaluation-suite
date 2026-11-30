"""list-query-executions-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-query-executions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["athena"]

# Within the model's 1..1024 length bounds, but never returned by a ListQueryExecutions page.
_FORGED = "c2ltMnJlYWwtbGlzdC1xdWVyaWVzLWZvcmdlZC0wMDAy"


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


def _settle(athena, qid, ctx):
    """Poll one execution to a terminal state and return it."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(180.0, (left - 30.0) if left else 180.0)
    while True:
        state = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]["State"]
        if state in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"query {qid!r} still {state!r} when its wait ran out")
        time.sleep(1.0)


def _all_ids(athena, workgroup):
    ids, token = [], None
    for _ in range(20):
        kwargs = {"WorkGroup": workgroup, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = athena.list_query_executions(**kwargs)
        ids.extend(page.get("QueryExecutionIds", []))
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError(f"ListQueryExecutions was still paging after 20 pages: {ids!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListQueryExecutions refuses a NextToken it never issued with InvalidRequestException, while
    the tokens it did issue page through the workgroup's executions, each exactly once.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ListQueryExecutions.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-athena-lqe-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-athena-lqe-wg-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real execution list token refusal",
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/q/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    started = []
    for n in (11, 22, 33):
        qid = athena.start_query_execution(QueryString=f"SELECT {n} AS v", WorkGroup=workgroup)[
            "QueryExecutionId"
        ]
        started.append(qid)
    for qid in started:
        state = _settle(athena, qid, ctx)
        assert state == "SUCCEEDED", f"SELECT in the workgroup ended {state!r}"

    # The history is eventually consistent; wait until it lists all three executions.
    deadline = time.monotonic() + 60.0
    while True:
        listed = _all_ids(athena, workgroup)
        if set(started) <= set(listed) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert sorted(listed) == sorted(started), (
        f"paging the workgroup one id at a time gave {len(listed)} id(s), "
        f"{len(set(listed))} distinct; expected exactly the {len(started)} started"
    )

    first = athena.list_query_executions(WorkGroup=workgroup, MaxResults=1)
    issued = first.get("NextToken")
    assert issued, "a workgroup with three executions, listed one at a time, issued no NextToken"
    assert issued != _FORGED, "the issued token equals the forged one"

    code, message = _error(
        lambda: athena.list_query_executions(WorkGroup=workgroup, MaxResults=1, NextToken=_FORGED)
    )
    assert (code, message) == ("InvalidRequestException", f"The nextPageToken is malformed: {_FORGED}"), (
        f"a forged NextToken was refused with {code!r}: {message!r}"
    )

    # The issued token still resumes after the refusal, on an execution the first page did not hold.
    resumed = athena.list_query_executions(WorkGroup=workgroup, MaxResults=1, NextToken=issued)
    ids = resumed.get("QueryExecutionIds", [])
    assert len(ids) == 1 and ids[0] in started and ids[0] not in first["QueryExecutionIds"], (
        f"the issued token resumed on {len(ids)} id(s), not one new execution of the workgroup"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
