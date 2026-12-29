"""flow-logs-enable-adds-delivery-statements-to-bucket-policy."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-logs-enable-adds-delivery-statements-to-bucket-policy"
GROUP = "flow-logs"
SERVICES = ["globalaccelerator", "s3"]

_DELIVERY = {"Service": "delivery.logs.amazonaws.com"}
_PREFIX = "edge-flows"


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _settled(ga, arn, budget_s: float) -> None:
    """Wait until the accelerator's configuration change has finished deploying."""
    deadline = time.monotonic() + budget_s
    status, pause = None, 2.0
    while time.monotonic() < deadline:
        status = ga.describe_accelerator(AcceleratorArn=arn)["Accelerator"]["Status"]
        if status == "DEPLOYED":
            return
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)
    raise AssertionError(f"accelerator still reports Status {status!r} after {budget_s}s")


def _remove_accelerator(ga, arn) -> None:
    """Delete the accelerator once its last change is deployed, then read it gone."""
    try:
        _settled(ga, arn, 600.0)
        ga.delete_accelerator(AcceleratorArn=arn)
    except ClientError as exc:
        if _code(exc) == "AcceleratorNotFoundException":
            return
        raise
    pause = 2.0
    for _ in range(10):
        try:
            ga.describe_accelerator(AcceleratorArn=arn)
        except ClientError as exc:
            if _code(exc) == "AcceleratorNotFoundException":
                return
            raise
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)
    raise AssertionError("the deleted accelerator still describes after ten reads")


def _remove_bucket(s3, name) -> None:
    """Drop every object version, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if _code(exc) != "NoSuchBucket":
            raise


def _as_list(value):
    return value if isinstance(value, list) else [value]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Turning flow logs on for a bucket the caller owns makes Global Accelerator add log-delivery
    write and ACL-check statements, scoped to the prefix and account, to the bucket's own policy
    while the statement the owner already had stays in it.
    """
    ga = ctx.client("globalaccelerator")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-gapol-")
    bucket_arn = f"arn:aws:s3:::{bucket}"

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    owner_statement = {
        "Sid": "OwnerReadsTagging",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "s3:GetBucketTagging",
        "Resource": bucket_arn,
    }
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [owner_statement]}),
    )

    accelerator = ga.create_accelerator(
        Name=ctx.unique_name("sim2real-behav-gapol-"),
        IpAddressType="IPV4",
        Enabled=False,
        IdempotencyToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Accelerator"]
    arn = accelerator["AcceleratorArn"]
    ctx.on_cleanup(lambda: _remove_accelerator(ga, arn))
    _settled(ga, arn, min(600.0, ctx.time_left() or 600.0))

    attrs = ga.update_accelerator_attributes(
        AcceleratorArn=arn,
        FlowLogsEnabled=True,
        FlowLogsS3Bucket=bucket,
        FlowLogsS3Prefix=_PREFIX,
    )["AcceleratorAttributes"]
    assert (attrs["FlowLogsEnabled"], attrs["FlowLogsS3Bucket"], attrs["FlowLogsS3Prefix"]) == (
        True, bucket, _PREFIX
    ), f"enabling flow logs answered {attrs!r}, expected them on for {bucket!r} under {_PREFIX!r}"

    statements = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    assert owner_statement in statements, (
        f"the owner's own statement is no longer in the bucket policy after flow logs were "
        f"enabled; the policy now holds {statements!r}"
    )
    delivery = [s for s in statements if s.get("Principal") == _DELIVERY]
    writes = [s for s in delivery if _as_list(s.get("Action")) == ["s3:PutObject"]]
    acl_checks = [s for s in delivery if _as_list(s.get("Action")) == ["s3:GetBucketAcl"]]
    assert len(writes) == 1 and len(acl_checks) == 1 and len(delivery) == 2, (
        f"expected one PutObject and one GetBucketAcl statement for {_DELIVERY!r}; the policy "
        f"holds {statements!r}"
    )
    write = writes[0]
    assert write["Effect"] == "Allow" and _as_list(write["Resource"]) == [
        f"{bucket_arn}/{_PREFIX}/AWSLogs/{ctx.account}/*"
    ], (
        f"the delivery write statement is not an Allow scoped to the prefix and account: {write!r}"
    )
    assert write.get("Condition", {}).get("StringEquals", {}).get("s3:x-amz-acl") == (
        "bucket-owner-full-control"
    ), f"the delivery write statement does not require the bucket-owner-full-control ACL: {write!r}"
    acl_check = acl_checks[0]
    assert acl_check["Effect"] == "Allow" and _as_list(acl_check["Resource"]) == [bucket_arn], (
        f"the delivery ACL-check statement is not an Allow on the bucket itself: {acl_check!r}"
    )

    on_read = ga.describe_accelerator_attributes(AcceleratorArn=arn)["AcceleratorAttributes"]
    assert (
        on_read["FlowLogsEnabled"], on_read["FlowLogsS3Bucket"], on_read.get("FlowLogsS3Prefix")
    ) == (True, bucket, _PREFIX), (
        f"an independent attributes read returned {on_read!r}, expected flow logs on for "
        f"{bucket!r} under {_PREFIX!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
