"""cancel-flow-executions-refuses-finished-run."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-flow-executions-refuses-finished-run"
GROUP = "state"
SERVICES = ["appflow"]

_ROWS = "sku,qty\nA-100,4\nB-200,9\nC-300,1\n"
_TERMINAL = {"Successful", "Error", "Canceled"}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3, label: str) -> str:
    name = ctx.unique_name(f"sim2real-behav-afdone-{label}-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drain_and_drop(s3, name), "NoSuchBucket"))
    return name


def _drain_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _grant_appflow(ctx, s3, bucket: str, actions: list[str]) -> None:
    statement = {
        "Sid": "AppFlowServiceAccess",
        "Effect": "Allow",
        "Principal": {"Service": "appflow.amazonaws.com"},
        "Action": actions,
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    )


def _delete_flow_and_wait(appflow, flow_name: str) -> None:
    """Force-delete the flow, then read until it is gone so its buckets outlive it."""
    appflow.delete_flow(flowName=flow_name, forceDelete=True)
    delay = 1.0
    for _ in range(15):
        try:
            appflow.describe_flow(flowName=flow_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"flow {flow_name!r} was still readable after its delete")


def _run_record(appflow, flow_name: str, execution_id: str):
    kwargs = {"flowName": flow_name}
    while True:
        page = appflow.describe_flow_execution_records(**kwargs)
        for rec in page["flowExecutions"]:
            if rec["executionId"] == execution_id:
                return rec
        if not page.get("nextToken"):
            return None
        kwargs["nextToken"] = page["nextToken"]


def _await_terminal(ctx, appflow, flow_name: str, execution_id: str):
    budget_s = min(420.0, _wait_budget(ctx, 90.0))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    rec = None
    while True:
        rec = _run_record(appflow, flow_name, execution_id)
        if rec is not None and rec["executionStatus"] in _TERMINAL:
            return rec
        if time.monotonic() + delay > deadline:
            raise AssertionError(
                f"run of {flow_name!r} did not finish within {budget_s:.0f}s; last record {rec!r}"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _landed_keys(s3, bucket: str, flow_name: str) -> set[str]:
    keys = set()
    for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=f"landed/{flow_name}/"
    ):
        keys.update(obj["Key"] for obj in page.get("Contents", []))
    return keys


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A run that already finished cannot be cancelled: CancelFlowExecutions lists its id as
    invalid, and the run stays Successful with its three records still in the destination.
    """
    s3 = ctx.client("s3")
    appflow = ctx.client("appflow")

    source = _make_bucket(ctx, s3, "src")
    target = _make_bucket(ctx, s3, "dst")
    _grant_appflow(ctx, s3, source, ["s3:GetObject", "s3:ListBucket"])
    _grant_appflow(ctx, s3, target, [
        "s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl", "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts", "s3:ListBucketMultipartUploads",
    ])
    s3.put_object(Bucket=source, Key="rows/stock.csv", Body=_ROWS.encode(), ContentType="text/csv")

    flow_name = ctx.unique_name("sim2real-behav-afdone-")
    appflow.create_flow(
        flowName=flow_name,
        triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={
            "connectorType": "S3",
            "sourceConnectorProperties": {"S3": {
                "bucketName": source, "bucketPrefix": "rows",
                "s3InputFormatConfig": {"s3InputFileType": "CSV"},
            }},
        },
        destinationFlowConfigList=[{
            "connectorType": "S3",
            "destinationConnectorProperties": {"S3": {
                "bucketName": target, "bucketPrefix": "landed",
                "s3OutputFormatConfig": {
                    "fileType": "JSON", "aggregationConfig": {"aggregationType": "SingleFile"},
                },
            }},
        }],
        tasks=[
            {"sourceFields": ["sku", "qty"], "connectorOperator": {"S3": "PROJECTION"},
             "taskType": "Filter"},
            *[{"sourceFields": [col], "connectorOperator": {"S3": "NO_OP"},
               "destinationField": col, "taskType": "Map",
               "taskProperties": {"SOURCE_DATA_TYPE": "string", "DESTINATION_DATA_TYPE": "string"}}
              for col in ("sku", "qty")],
        ],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _delete_flow_and_wait(appflow, flow_name),
                             "ResourceNotFoundException"))

    execution_id = appflow.start_flow(flowName=flow_name)["executionId"]
    finished = _await_terminal(ctx, appflow, flow_name, execution_id)
    assert finished["executionStatus"] == "Successful", (
        f"the run ended {finished['executionStatus']!r}, expected 'Successful'; record {finished!r}"
    )
    processed = finished["executionResult"]["recordsProcessed"]
    assert processed == 3, f"the run processed {processed!r} records, expected 3"
    landed_before = _landed_keys(s3, target, flow_name)
    assert len(landed_before) == 1, (
        f"expected one aggregated output object, found {sorted(landed_before)!r}"
    )

    answer = appflow.cancel_flow_executions(flowName=flow_name, executionIds=[execution_id])
    assert answer.get("invalidExecutions") == [execution_id], (
        f"cancelling the finished run should report exactly its id as invalid, got "
        f"invalidExecutions={answer.get('invalidExecutions')!r}"
    )

    after = _run_record(appflow, flow_name, execution_id)
    assert after is not None and after["executionStatus"] == "Successful", (
        f"the finished run's record changed after the refused cancel: {after!r}"
    )
    landed_after = _landed_keys(s3, target, flow_name)
    assert landed_after == landed_before, (
        f"destination objects changed after the refused cancel: before {sorted(landed_before)!r}, "
        f"after {sorted(landed_after)!r}"
    )
    body = s3.get_object(Bucket=target, Key=next(iter(landed_after)))["Body"].read().decode()
    skus = sorted(json.loads(line)["sku"] for line in body.splitlines() if line.strip())
    assert skus == ["A-100", "B-200", "C-300"], (
        f"the destination object holds skus {skus!r}, expected the three source rows"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
