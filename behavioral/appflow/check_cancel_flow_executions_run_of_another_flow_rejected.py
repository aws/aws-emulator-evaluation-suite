"""cancel-flow-executions-run-of-another-flow-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-flow-executions-run-of-another-flow-rejected"
GROUP = "state"
SERVICES = ["appflow"]

# Enough rows that both runs are still live when a cancel follows their starts at once.
_N = 600000
_COLUMNS = ("seq", "label")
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
    bucket = ctx.unique_name(f"sim2real-afcan-{role}-").lower()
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


def _s3_flow(ctx, appflow, source: str, sink: str) -> str:
    """An on-demand S3-to-S3 flow of this check that copies both columns unchanged."""
    flow = ctx.unique_name("sim2real-afcan-")
    appflow.create_flow(
        flowName=flow,
        triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "ledger",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        destinationFlowConfigList=[{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": sink, "bucketPrefix": "mirror",
                   "s3OutputFormatConfig": {"fileType": "CSV"}}}}],
        tasks=[{"taskType": "Filter", "sourceFields": list(_COLUMNS),
                "connectorOperator": {"S3": "PROJECTION"}}]
        + [{"taskType": "Map", "sourceFields": [col], "destinationField": col,
            "connectorOperator": {"S3": "NO_OP"}, "taskProperties": {}} for col in _COLUMNS],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_undo_unless_missing(lambda: _remove_flow(appflow, flow),
                                        "ResourceNotFoundException"))
    return flow


def _row_count(s3, bucket: str, execution_id: str) -> int:
    """The data rows, header excluded, in the objects the destination holds for one run."""
    total = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            if f"/{execution_id}" in item["Key"]:
                text = s3.get_object(Bucket=bucket, Key=item["Key"])["Body"].read().decode()
                total += sum(1 for line in text.splitlines() if line.strip()) - 1
    return total


def _buckets(ctx, s3) -> tuple[str, str]:
    source = _appflow_bucket(ctx, s3, "in", ["s3:GetObject", "s3:ListBucket"])
    sink = _appflow_bucket(ctx, s3, "out", [
        "s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl", "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts", "s3:ListBucketMultipartUploads"])
    body = ",".join(_COLUMNS) + "\n" + "".join(f"{i},entry-{i}\n" for i in range(_N))
    s3.put_object(Bucket=source, Key="ledger/entries.csv", Body=body.encode())
    return source, sink


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CancelFlowExecutions refuses a run id of another flow: it lists only that id as invalid
    while it accepts the named flow's own live run, and the other run completes with every row.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_CancelFlowExecutions.html
    """
    s3 = ctx.client("s3")
    appflow = ctx.client("appflow")
    source, sink = _buckets(ctx, s3)
    owner = _s3_flow(ctx, appflow, source, sink)
    named = _s3_flow(ctx, appflow, source, sink)

    # The named flow's run starts first and the other flow's run of the same rows after it, so
    # a cancel that accepts the older run as still live reaches the younger one live as well.
    own = appflow.start_flow(flowName=named).get("executionId")
    assert isinstance(own, str) and _ID.fullmatch(own), (
        f"StartFlow of the named flow returned executionId {own!r}")
    foreign = appflow.start_flow(flowName=owner).get("executionId")
    assert isinstance(foreign, str) and _ID.fullmatch(foreign) and foreign != own, (
        f"StartFlow of the owning flow returned executionId {foreign!r}")

    answer = appflow.cancel_flow_executions(flowName=named, executionIds=[foreign, own])
    invalid = answer.get("invalidExecutions")
    assert invalid == [foreign], (
        f"naming another flow's run beside the flow's own live run reported invalidExecutions "
        f"{invalid!r}, expected exactly the other flow's run id and not the accepted own run")

    spared = _settled_runs(ctx, appflow, owner, {foreign})[foreign]
    assert spared["executionStatus"] == "Successful", (
        f"the other flow's run ended {spared['executionStatus']!r} after the refused cancel")
    processed = spared["executionResult"]["recordsProcessed"]
    assert processed == _N, f"the other flow's run processed {processed!r} records, not {_N}"
    landed = _row_count(s3, sink, foreign)
    assert landed == _N, f"the destination holds {landed} rows for that run, expected {_N}"

    # An accepted cancel ends the own run Canceled, or Successful when it finished first.
    ended = _settled_runs(ctx, appflow, named, {own})
    assert ended[own]["executionStatus"] in {"Canceled", "Successful"}, (
        f"the named flow's own run ended {ended[own]['executionStatus']!r} after its cancel")
    assert foreign not in ended, (
        f"the named flow lists {len(ended)} run(s), among them the other flow's run")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
