"""query-without-output-location-rejected-and-audited-with-its-error."""

from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-without-output-location-rejected-and-audited-with-its-error"
GROUP = "audit"
SERVICES = ["athena", "cloudtrail"]

_QUERY = "SELECT 41 + 1 AS answer"
# Athena writes a CSV result with its column header and every value double-quoted.
_ROWS = '"answer"\n"42"\n'
_NO_OUTPUT = (
    "No output location provided. You did not provide an output location for  your query "
    "results. Either specify an S3 bucket location or enable Athena managed query results "
    "in your workgroup settings."
)
# Event history indexes a management event a few minutes after the call; this bounds the poll.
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
    "cap:c3",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A query with no output location is refused with InvalidRequestException and runs nothing; the
    audit trail records it with that code and message, beside the same query given a location."""
    athena = ctx.client("athena")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-aqct-").lower()[:63]
    # S3 refuses a LocationConstraint naming us-east-1, the one Region that omits it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xsvc-aqct-")[:128]
    athena.create_work_group(Name=workgroup, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    refused_token, control_token = str(uuid.uuid4()), str(uuid.uuid4())
    code, message, refused_rid = _refusal(
        lambda: athena.start_query_execution(
            QueryString=_QUERY, WorkGroup=workgroup, ClientRequestToken=refused_token
        )
    )
    assert (code, message) == ("InvalidRequestException", _NO_OUTPUT), (
        f"a query in a workgroup with no output location answered {(code, message)!r}, expected "
        f"{('InvalidRequestException', _NO_OUTPUT)!r}"
    )
    ran = athena.list_query_executions(WorkGroup=workgroup).get("QueryExecutionIds", [])
    assert ran == [], f"the refused query still left executions in the workgroup: {ran!r}"

    location = f"s3://{bucket}/results/"
    started = athena.start_query_execution(
        QueryString=_QUERY,
        WorkGroup=workgroup,
        ClientRequestToken=control_token,
        ResultConfiguration={"OutputLocation": location},
    )
    qid = started["QueryExecutionId"]
    control_rid = started["ResponseMetadata"]["RequestId"]
    assert isinstance(qid, str) and len(qid) == 36, f"query execution id has shape {qid!r}"
    status = _query_state(ctx, athena, qid)
    assert status["State"] == "SUCCEEDED", f"the control query ended {status!r}"
    execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
    written = execution["ResultConfiguration"]["OutputLocation"]
    assert written == f"{location}{qid}.csv", (
        f"the control query wrote its results to {written!r}, expected the location it was given "
        f"followed by its execution id"
    )
    rows = _result_text(s3, written)
    assert rows == _ROWS, f"the control query's result object holds {rows!r}, expected {_ROWS!r}"
    ran = athena.list_query_executions(WorkGroup=workgroup).get("QueryExecutionIds", [])
    assert ran == [qid], f"the workgroup lists executions {ran!r}, expected only {qid!r}"

    assert refused_rid != control_rid, f"both calls share request id shape {len(refused_rid)}"
    records = _trail_records(ctx, ct, since, {refused_rid, control_rid})
    refused, control = records[refused_rid], records[control_rid]

    for label, record, token in (
        ("refused", refused, refused_token),
        ("control", control, control_token),
    ):
        head = (record.get("eventSource"), record.get("eventName"), record.get("readOnly"))
        assert head == ("athena.amazonaws.com", "StartQueryExecution", False), (
            f"the {label} record is {head!r}, expected an athena StartQueryExecution write"
        )
        assert record.get("recipientAccountId") == ctx.account, (
            f"the {label} record names recipient {record.get('recipientAccountId')!r}"
        )
        params = record.get("requestParameters") or {}
        seen = (params.get("workGroup"), params.get("clientRequestToken"), params.get("queryString"))
        assert seen == (workgroup, token, _HIDDEN), (
            f"the {label} record's requestParameters are {params!r}, expected workGroup "
            f"{workgroup!r}, the token sent and the query text withheld as {_HIDDEN!r}"
        )

    got = (refused.get("errorCode"), refused.get("errorMessage"), refused.get("responseElements"))
    assert got == ("InvalidRequestException", _NO_OUTPUT, None), (
        f"the refused call was audited as {got!r}, expected the code and message the caller got "
        f"and no response elements"
    )

    assert "errorCode" not in control and "errorMessage" not in control, (
        f"the accepted call was audited with error {control.get('errorCode')!r} "
        f"{control.get('errorMessage')!r}"
    )
    assert (control.get("responseElements") or {}).get("queryExecutionId") == qid, (
        f"the accepted call's responseElements are {control.get('responseElements')!r}, "
        f"expected queryExecutionId {qid!r}"
    )
    recorded_location = (
        (control.get("requestParameters") or {}).get("resultConfiguration") or {}
    ).get("outputLocation")
    assert recorded_location == location, (
        f"the accepted call's recorded output location is {recorded_location!r}, expected "
        f"{location!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
