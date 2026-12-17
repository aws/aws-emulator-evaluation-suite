"""create-flow-client-token-reuse-with-changed-description-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-client-token-reuse-with-changed-description-rejected"
GROUP = "idempotency"
SERVICES = ["appflow"]

_HASH_MISMATCH = (
    "Conflict executing request: The request body hash values of the idempotency record and "
    "the request do not match or the idempotency record has expired."
)


def _gone_ok(undo, *missing):
    """A cleanup that runs ``undo()`` and treats only the ``missing`` codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _owned_bucket(ctx, s3, role, actions):
    """A tagged bucket whose policy lets AppFlow, for this account only, perform ``actions``."""
    name = ctx.unique_name(f"sim2real-aftok-{role}-").lower()
    # us-east-1 is the one Region where S3 refuses an explicit LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "appflow.amazonaws.com"},
        "Action": actions,
        "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    return name


def _flows_named(appflow, name):
    """Every ListFlows entry, across pages, whose flowName is ``name``."""
    hits, token = [], None
    while True:
        page = appflow.list_flows(**({"nextToken": token} if token else {}))
        hits += [f for f in page["flows"] if f["flowName"] == name]
        token = page.get("nextToken")
        if not token:
            return hits


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateFlow replayed with its client token and identical input returns the same flow once;
    the same token with a changed description is refused with ConflictException, flow unchanged.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_CreateFlow.html
    """
    appflow = ctx.client("appflow")
    s3 = ctx.client("s3")
    source = _owned_bucket(ctx, s3, "in", ["s3:ListBucket", "s3:GetObject"])
    target = _owned_bucket(ctx, s3, "out", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    flow = ctx.unique_name("sim2real-aftok-flow-")
    token = ctx.unique_name("create-flow-")
    request = {
        "flowName": flow,
        "description": "orders export",
        "triggerConfig": {"triggerType": "OnDemand"},
        "sourceFlowConfig": {"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "orders",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        "destinationFlowConfigList": [{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": target, "bucketPrefix": "exported",
                   "s3OutputFormatConfig": {"fileType": "JSON"}}}}],
        "tasks": [
            {"sourceFields": ["order_id"], "connectorOperator": {"S3": "PROJECTION"},
             "taskType": "Filter"},
            {"sourceFields": ["order_id"], "connectorOperator": {"S3": "NO_OP"},
             "destinationField": "order_id", "taskType": "Map", "taskProperties": {}},
        ],
        "tags": {"sim2real": CHECK},
        "clientToken": token,
    }

    first = appflow.create_flow(**request)
    ctx.on_cleanup(_gone_ok(lambda: appflow.delete_flow(flowName=flow, forceDelete=True),
                            "ResourceNotFoundException"))
    pattern = rf"arn:aws[a-z-]*:appflow:{re.escape(ctx.region)}:{ctx.account}:flow/{re.escape(flow)}"
    assert re.fullmatch(pattern, first["flowArn"]), f"flowArn {first['flowArn']!r} !~ {pattern!r}"
    before = appflow.describe_flow(flowName=flow)

    # The positive control: the identical request under the same token answers as the first did.
    replay = appflow.create_flow(**request)
    got = {k: replay.get(k) for k in ("flowArn", "flowStatus")}
    want = {"flowArn": first["flowArn"], "flowStatus": first["flowStatus"]}
    assert got == want, f"the identical replay answered {got!r}, expected the first answer {want!r}"

    changed = {**request, "description": "orders export, revised"}
    got = _refusal(lambda: appflow.create_flow(**changed))
    assert got == ("ConflictException", _HASH_MISMATCH), (
        f"reusing the token with a changed description: {got!r}"
    )

    after = appflow.describe_flow(flowName=flow)
    keys = ("flowArn", "description", "createdAt", "lastUpdatedAt", "flowStatus")
    got = {k: after.get(k) for k in keys}
    want = {k: before.get(k) for k in keys}
    assert want["description"] == "orders export", f"DescribeFlow read {before!r}"
    assert got == want, f"after the replay and the refusal DescribeFlow read {got!r}, not {want!r}"
    listed = _flows_named(appflow, flow)
    assert [f["flowArn"] for f in listed] == [first["flowArn"]], (
        f"ListFlows holds {len(listed)} flow(s) named for this run: {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
