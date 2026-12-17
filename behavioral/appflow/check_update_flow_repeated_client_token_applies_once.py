"""update-flow-repeated-client-token-applies-once."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-flow-repeated-client-token-applies-once"
GROUP = "idempotency"
SERVICES = ["appflow"]


def _undo(fn, *absent_codes):
    """Cleanup callable for ``fn``; it passes only on the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _bucket_for_appflow(ctx, s3, tag, actions):
    name = ctx.unique_name(f"sim2real-afupd-{tag}-").lower()
    # us-east-1 is the one Region where S3 refuses an explicit LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    grant = {
        "Effect": "Allow",
        "Principal": {"Service": "appflow.amazonaws.com"},
        "Action": actions,
        "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [grant]}))
    return name


def _definition(source, target, description):
    """The flow members CreateFlow and UpdateFlow share, with ``description`` as given."""
    return {
        "description": description,
        "triggerConfig": {"triggerType": "OnDemand"},
        "sourceFlowConfig": {"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "ledger",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        "destinationFlowConfigList": [{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": target, "bucketPrefix": "copied",
                   "s3OutputFormatConfig": {"fileType": "JSON"}}}}],
        "tasks": [
            {"sourceFields": ["entry"], "connectorOperator": {"S3": "PROJECTION"},
             "taskType": "Filter"},
            {"sourceFields": ["entry"], "connectorOperator": {"S3": "NO_OP"},
             "destinationField": "entry", "taskType": "Map", "taskProperties": {}},
        ],
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateFlow repeated with the same client token and input is applied once: the replay
    answers alike and leaves lastUpdatedAt alone, while a new token re-applies and advances it.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_UpdateFlow.html
    """
    appflow = ctx.client("appflow")
    s3 = ctx.client("s3")
    source = _bucket_for_appflow(ctx, s3, "src", ["s3:ListBucket", "s3:GetObject"])
    target = _bucket_for_appflow(ctx, s3, "dst", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    flow = ctx.unique_name("sim2real-afupd-flow-")
    appflow.create_flow(flowName=flow, tags={"sim2real": CHECK},
                        clientToken=ctx.unique_name("create-"),
                        **_definition(source, target, "nightly ledger copy"))
    ctx.on_cleanup(_undo(lambda: appflow.delete_flow(flowName=flow, forceDelete=True),
                         "ResourceNotFoundException"))
    created = appflow.describe_flow(flowName=flow)

    update = {"flowName": flow, "clientToken": ctx.unique_name("update-"),
              **_definition(source, target, "hourly ledger copy")}
    first = appflow.update_flow(**update)
    applied = appflow.describe_flow(flowName=flow)
    assert applied.get("description") == "hourly ledger copy", (
        f"after UpdateFlow the description reads {applied.get('description')!r}"
    )
    assert applied["lastUpdatedAt"] > created["lastUpdatedAt"], (
        f"UpdateFlow left lastUpdatedAt at {applied['lastUpdatedAt']!r} "
        f"(created {created['lastUpdatedAt']!r})"
    )

    replay = appflow.update_flow(**update)
    assert replay["flowStatus"] == first["flowStatus"], (
        f"the replay answered flowStatus {replay['flowStatus']!r}, the first {first['flowStatus']!r}"
    )
    replayed = appflow.describe_flow(flowName=flow)
    keys = ("description", "createdAt", "lastUpdatedAt", "flowStatus")
    got = {k: replayed.get(k) for k in keys}
    want = {k: applied.get(k) for k in keys}
    assert got == want, f"the same-token replay changed the flow: {got!r}, expected {want!r}"

    # The same input under a fresh token is a new request, so it is applied again.
    appflow.update_flow(**{**update, "clientToken": ctx.unique_name("again-")})
    reapplied = appflow.describe_flow(flowName=flow)
    assert reapplied["lastUpdatedAt"] > applied["lastUpdatedAt"], (
        f"a fresh-token UpdateFlow left lastUpdatedAt at {reapplied['lastUpdatedAt']!r} "
        f"(was {applied['lastUpdatedAt']!r})"
    )
    assert reapplied.get("description") == "hourly ledger copy", (
        f"after the fresh-token update the description reads {reapplied.get('description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
