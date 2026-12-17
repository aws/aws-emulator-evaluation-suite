"""query-without-output-location-rejected-and-audited."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-without-output-location-rejected-and-audited"
GROUP = "eventing"
SERVICES = ["athena", "cloudtrail"]

# Event history surfaces a management event minutes after the call; this bounds that wait.
_EVENT_BUDGET_S = 900.0
_QUERY_BUDGET_S = 120.0
_PAGE_LIMIT = 20

# AWS words this message with two spaces after "location for".
_NO_OUTPUT = (
    "No output location provided. You did not provide an output location for  your query "
    "results. Either specify an S3 bucket location or enable Athena managed query results "
    "in your workgroup settings."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})


def _records(ct, workgroup: str, since, settled, budget_s: float) -> list[dict]:
    """Poll event history until this workgroup's StartQueryExecution records satisfy ``settled``."""
    deadline = time.monotonic() + budget_s
    while True:
        found, token = [], None
        for _ in range(_PAGE_LIMIT):
            kw = {
                "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "StartQueryExecution"}],
                "StartTime": since,
            }
            if token:
                kw["NextToken"] = token
            page = ct.lookup_events(**kw)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if (record.get("requestParameters") or {}).get("workGroup") == workgroup:
                    found.append(record)
            token = page.get("NextToken")
            if not token:
                break
        if found and settled(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"StartQueryExecution records for this workgroup did not settle within {budget_s:.0f}s: "
                f"{[r.get('errorCode') for r in found]!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With no output location in the request or the workgroup, StartQueryExecution is refused
    with InvalidRequestException, starts no query, and CloudTrail records that error and message.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/query-results-specify-location-workgroup.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")
    workgroup = ctx.unique_name("sim2real-xsvc-wg-")
    bucket = ctx.unique_name("sim2real-xsvc-res-").lower()

    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    athena.create_work_group(
        Name=workgroup,
        Configuration={"EnforceWorkGroupConfiguration": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    got = _refusal(lambda: athena.start_query_execution(QueryString="SELECT 1", WorkGroup=workgroup))
    assert got == ("InvalidRequestException", _NO_OUTPUT), f"the query was refused with {got!r}"

    query_id = athena.start_query_execution(
        QueryString="SELECT 1",
        WorkGroup=workgroup,
        ResultConfiguration={"OutputLocation": f"s3://{bucket}/results/"},
    )["QueryExecutionId"]
    assert re.fullmatch(r"[0-9a-f-]{36}", query_id), f"QueryExecutionId has an unexpected form: {query_id!r}"
    deadline = time.monotonic() + _cap(ctx, _QUERY_BUDGET_S)
    while True:
        state = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]["State"]
        if state in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        assert time.monotonic() < deadline, f"the control query was still {state!r} at its deadline"
        time.sleep(2)
    assert state == "SUCCEEDED", f"the control query with an output location ended {state!r}"

    listed = {q for page in athena.get_paginator("list_query_executions").paginate(WorkGroup=workgroup)
              for q in page["QueryExecutionIds"]}
    assert listed == {query_id}, f"the workgroup holds {len(listed)} queries; only the control should exist"

    records = _records(
        ct, workgroup, since,
        lambda rs: {"InvalidRequestException", None} <= {r.get("errorCode") for r in rs},
        _cap(ctx, _EVENT_BUDGET_S),
    )
    refused = [r for r in records if r.get("errorCode") == "InvalidRequestException"]
    accepted = [r for r in records if "errorCode" not in r]
    assert len(accepted) == 1, f"{len(accepted)} accepted StartQueryExecution records for one control query"
    assert (accepted[0].get("responseElements") or {}).get("queryExecutionId") == query_id, (
        "the accepted record does not carry the control query's id"
    )
    assert refused[0]["eventSource"] == "athena.amazonaws.com", f"eventSource was {refused[0]['eventSource']!r}"
    assert refused[0]["errorMessage"] == _NO_OUTPUT, f"the recorded errorMessage was {refused[0]['errorMessage']!r}"
    assert not refused[0].get("responseElements"), (
        f"the refused call was recorded with responseElements {refused[0].get('responseElements')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
