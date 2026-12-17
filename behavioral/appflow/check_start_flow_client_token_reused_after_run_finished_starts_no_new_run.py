"""start-flow-client-token-reused-after-run-finished-starts-no-new-run."""
from __future__ import annotations

import csv
import io
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-flow-client-token-reused-after-run-finished-starts-no-new-run"
GROUP = "idempotency"
SERVICES = ["appflow"]

_COLUMNS = ("code", "city")
_ROWS = [("PDX", "Portland"), ("SEA", "Seattle"), ("BOI", "Boise")]
_DONE = {"Successful", "Error", "Canceled"}
_ID = re.compile(r"\S{1,256}")


def _undo_unless_missing(undo, *missing: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _appflow_bucket(ctx, s3, role: str, actions: list[str]) -> str:
    """A bucket of this check that the AppFlow service principal may use for this account."""
    bucket = ctx.unique_name(f"sim2real-aftokdone-{role}-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_undo_unless_missing(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    grant = {
        "Effect": "Allow",
        "Principal": {"Service": "appflow.amazonaws.com"},
        "Action": actions,
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [grant]}))
    return bucket


def _remove_flow(appflow, flow: str) -> None:
    """Force-delete the flow and read until it is gone, so its buckets are dropped after it."""
    appflow.delete_flow(flowName=flow, forceDelete=True)
    pause = 1.0
    for _ in range(12):
        try:
            appflow.describe_flow(flowName=flow)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"flow {flow!r} still described after its forced delete")


def _runs(appflow, flow: str) -> dict:
    """Every run record of ``flow`` by execution id."""
    found, token = {}, None
    while True:
        page = appflow.describe_flow_execution_records(
            flowName=flow, **({"nextToken": token} if token else {}))
        for rec in page["flowExecutions"]:
            found[rec["executionId"]] = rec
        token = page.get("nextToken")
        if not token:
            return found


def _settled_runs(ctx, appflow, flow: str, expected: set) -> dict:
    """Poll until each expected run is listed and finished; raise when the time runs out."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(420.0, left - 60.0))
    pause = 1.0
    while True:
        seen = _runs(appflow, flow)
        if expected <= set(seen) and all(seen[e]["executionStatus"] in _DONE for e in expected):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"runs {sorted(expected)!r} of {flow!r} did not all finish; records "
                f"{[(k, v['executionStatus']) for k, v in seen.items()]!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _output_rows(s3, bucket: str, execution_id: str) -> list:
    """The data rows the destination holds in the objects written for one run."""
    rows = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            if f"/{execution_id}" not in item["Key"]:
                continue
            text = s3.get_object(Bucket=bucket, Key=item["Key"])["Body"].read().decode()
            parsed = [tuple(r) for r in csv.reader(io.StringIO(text)) if r]
            assert parsed and parsed[0] == _COLUMNS, (
                f"an output object starts with {parsed[:1]!r}, expected the header {_COLUMNS!r}")
            rows.extend(parsed[1:])
    return rows


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A StartFlow repeating a finished run's clientToken returns that run's executionId and
    starts nothing: once a new-token run has finished, the flow lists only those two runs and
    the destination holds only their rows.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_StartFlow.html
    """
    s3 = ctx.client("s3")
    appflow = ctx.client("appflow")
    source = _appflow_bucket(ctx, s3, "in", ["s3:GetObject", "s3:ListBucket"])
    sink = _appflow_bucket(ctx, s3, "out", [
        "s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl", "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts", "s3:ListBucketMultipartUploads"])
    csv_body = ",".join(_COLUMNS) + "\n" + "".join(",".join(r) + "\n" for r in _ROWS)
    s3.put_object(Bucket=source, Key="drop/airports.csv", Body=csv_body.encode())

    flow = ctx.unique_name("sim2real-aftokdone-")
    appflow.create_flow(
        flowName=flow,
        triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "drop",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        destinationFlowConfigList=[{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": sink, "bucketPrefix": "archive",
                   "s3OutputFormatConfig": {"fileType": "CSV"}}}}],
        tasks=[{"taskType": "Filter", "sourceFields": list(_COLUMNS),
                "connectorOperator": {"S3": "PROJECTION"}}]
        + [{"taskType": "Map", "sourceFields": [col], "destinationField": col,
            "connectorOperator": {"S3": "NO_OP"}, "taskProperties": {}} for col in _COLUMNS],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_undo_unless_missing(lambda: _remove_flow(appflow, flow),
                                        "ResourceNotFoundException"))

    token = f"sim2real-{uuid.uuid4()}"
    first_id = appflow.start_flow(flowName=flow, clientToken=token).get("executionId")
    assert isinstance(first_id, str) and _ID.fullmatch(first_id), (
        f"StartFlow of an on-demand flow returned executionId {first_id!r}")
    finished = _settled_runs(ctx, appflow, flow, {first_id})[first_id]
    assert finished["executionStatus"] == "Successful", (
        f"the first run ended {finished['executionStatus']!r}, expected 'Successful'")

    replay = appflow.start_flow(flowName=flow, clientToken=token).get("executionId")
    assert replay == first_id, (
        f"repeating the finished run's clientToken returned executionId {replay!r}, "
        f"not the finished run's")

    # A new token started after the repeat is the control: its run must appear in the same
    # records and objects, and once it has finished a run the repeat started would show too.
    control_id = appflow.start_flow(flowName=flow, clientToken=f"sim2real-{uuid.uuid4()}").get(
        "executionId")
    assert isinstance(control_id, str) and _ID.fullmatch(control_id) and control_id != first_id, (
        f"StartFlow with a new clientToken returned executionId {control_id!r}; expected a new run")

    after = _settled_runs(ctx, appflow, flow, {first_id, control_id})
    assert after[control_id]["executionStatus"] == "Successful", (
        f"the new-token run ended {after[control_id]['executionStatus']!r}, expected 'Successful'")
    assert sorted(_output_rows(s3, sink, control_id)) == sorted(_ROWS), (
        "the destination does not hold the new-token run's rows")
    reread = _runs(appflow, flow)
    assert set(after) == set(reread) == {first_id, control_id}, (
        f"the flow lists {len(after)} then {len(reread)} run record(s) after the repeat; "
        f"expected only the first run and the new-token run")
    assert reread[first_id]["executionStatus"] == "Successful", (
        f"the finished run reads {reread[first_id]['executionStatus']!r} after the repeat")
    landed = sorted(_output_rows(s3, sink, first_id))
    assert landed == sorted(_ROWS), f"the destination holds rows {landed!r} for the first run"
    objects = [item["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=sink)
               for item in page.get("Contents", [])]
    strays = [key for key in objects if f"/{first_id}" not in key and f"/{control_id}" not in key]
    assert strays == [], f"{len(strays)} destination object(s) belong to no started run"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
