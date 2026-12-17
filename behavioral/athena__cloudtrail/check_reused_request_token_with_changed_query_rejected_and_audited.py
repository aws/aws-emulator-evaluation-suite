"""reused-request-token-with-changed-query-rejected-and-audited."""

from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reused-request-token-with-changed-query-rejected-and-audited"
GROUP = "audit"
SERVICES = ["athena", "cloudtrail"]

_FIRST = "SELECT 20 + 22 AS answer"
_SECOND = "SELECT 50 - 8 AS answer"
# Athena writes a CSV result with its column header and every value double-quoted.
_ROWS = '"answer"\n"42"\n'
# Event history keeps the call's arguments but withholds the query text itself.
_HIDDEN = "***OMITTED***"
_TRAIL_BUDGET_S = 600.0
_QUERY_BUDGET_S = 120.0
_PAGES = 30


def _refusal(fn):
    """(code, message, request id) of a call that must be refused; a success raises."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the call was accepted where a refusal is due: {resp!r}")


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _result_text(s3, uri):
    """The text of the result object a query wrote at its s3:// output location."""
    bucket, _, key = uri[len("s3://") :].partition("/")
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _query_state(ctx, athena, qid):
    deadline = time.monotonic() + _cap(ctx, _QUERY_BUDGET_S)
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query {qid} still {status['State']!r} at its deadline")
        time.sleep(1.0)


def _trail_records(ctx, ct, since, request_ids):
    """The StartQueryExecution records whose requestID is one of request_ids, keyed by it."""
    deadline = time.monotonic() + _cap(ctx, _TRAIL_BUDGET_S)
    found = {}
    while True:
        token = None
        for _ in range(_PAGES):
            kw = {
                "StartTime": since,
                "EndTime": datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(minutes=5),
                "LookupAttributes": [
                    {"AttributeKey": "EventName", "AttributeValue": "StartQueryExecution"}
                ],
                "MaxResults": 50,
            }
            if token:
                kw["NextToken"] = token
            page = ct.lookup_events(**kw)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if record.get("requestID") in request_ids:
                    found[record["requestID"]] = record
            token = page.get("NextToken")
            if not token:
                break
        if len(found) == len(request_ids):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history holds {len(found)} of the {len(request_ids)} StartQueryExecution "
                f"records by request id {sorted(request_ids)!r}"
            )
        time.sleep(2.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A ClientRequestToken replayed with the same query returns the first execution, and replayed
    with other query text is refused; the audit trail records all three calls with that outcome."""
    athena = ctx.client("athena")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-aqtk-").lower()[:63]
    # S3 refuses a LocationConstraint naming us-east-1, the one Region that omits it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xsvc-aqtk-")[:128]
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    token = str(uuid.uuid4())
    first = athena.start_query_execution(
        QueryString=_FIRST, WorkGroup=workgroup, ClientRequestToken=token
    )
    qid = first["QueryExecutionId"]
    assert isinstance(qid, str) and len(qid) == 36, f"query execution id has shape {qid!r}"
    status = _query_state(ctx, athena, qid)
    assert status["State"] == "SUCCEEDED", f"the first query ended {status!r}"
    written = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"][
        "ResultConfiguration"
    ]["OutputLocation"]
    rows = _result_text(s3, written)
    assert rows == _ROWS, f"the first query's result object holds {rows!r}, expected {_ROWS!r}"

    replay = athena.start_query_execution(
        QueryString=_FIRST, WorkGroup=workgroup, ClientRequestToken=token
    )
    assert replay["QueryExecutionId"] == qid, (
        f"the same token and query started {replay['QueryExecutionId']!r}, expected {qid!r}"
    )

    code, message, changed_rid = _refusal(
        lambda: athena.start_query_execution(
            QueryString=_SECOND, WorkGroup=workgroup, ClientRequestToken=token
        )
    )
    expected = ("InvalidRequestException", "Idempotent parameters do not match")
    assert (code, message) == expected, (
        f"the token reused with other query text answered {(code, message)!r}, expected "
        f"{expected!r}"
    )

    ran = athena.list_query_executions(WorkGroup=workgroup).get("QueryExecutionIds", [])
    assert ran == [qid], f"the workgroup lists executions {ran!r}, expected only {qid!r}"
    stored = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Query"]
    assert stored == _FIRST, f"the execution holds query {stored!r}, expected {_FIRST!r}"

    rids = {
        "first": first["ResponseMetadata"]["RequestId"],
        "replay": replay["ResponseMetadata"]["RequestId"],
        "changed": changed_rid,
    }
    assert len(set(rids.values())) == 3, f"the three calls share request ids: {len(set(rids.values()))}"
    records = _trail_records(ctx, ct, since, set(rids.values()))
    for label, rid in rids.items():
        record = records[rid]
        head = (record.get("eventSource"), record.get("eventName"), record.get("readOnly"))
        assert head == ("athena.amazonaws.com", "StartQueryExecution", False), (
            f"the {label} record is {head!r}, expected an athena StartQueryExecution write"
        )
        params = record.get("requestParameters") or {}
        seen = (params.get("workGroup"), params.get("clientRequestToken"), params.get("queryString"))
        assert seen == (workgroup, token, _HIDDEN), (
            f"the {label} record's requestParameters are {params!r}, expected workGroup "
            f"{workgroup!r}, the shared token and the query text withheld as {_HIDDEN!r}"
        )
    for label in ("first", "replay"):
        record = records[rids[label]]
        assert "errorCode" not in record, (
            f"the {label} call was audited with error {record.get('errorCode')!r}"
        )
        assert (record.get("responseElements") or {}).get("queryExecutionId") == qid, (
            f"the {label} record's responseElements are {record.get('responseElements')!r}, "
            f"expected queryExecutionId {qid!r}"
        )
    changed = records[rids["changed"]]
    got = (changed.get("errorCode"), changed.get("errorMessage"), changed.get("responseElements"))
    assert got == ("InvalidRequestException", message, None), (
        f"the refused call was audited as {got!r}, expected the code and message the caller got "
        f"and no response elements"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
