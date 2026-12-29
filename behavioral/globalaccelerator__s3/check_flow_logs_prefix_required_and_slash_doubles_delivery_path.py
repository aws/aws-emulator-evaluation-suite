"""flow-logs-prefix-required-and-slash-doubles-delivery-path."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-logs-prefix-required-and-slash-doubles-delivery-path"
GROUP = "flow-logs"
SERVICES = ["globalaccelerator", "s3"]


def _err(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _refused(fn):
    """(code, message) fn() was refused with; a call that succeeds raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        e = exc.response.get("Error", {})
        return e.get("Code"), e.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _until_deployed(ga, arn, budget_s: float) -> None:
    """Block until the accelerator reports DEPLOYED, or raise once budget_s has passed."""
    deadline = time.monotonic() + budget_s
    status, nap = None, 2.0
    while time.monotonic() < deadline:
        status = ga.describe_accelerator(AcceleratorArn=arn)["Accelerator"]["Status"]
        if status == "DEPLOYED":
            return
        time.sleep(nap)
        nap = min(15.0, nap * 1.5)
    raise AssertionError(f"accelerator never left Status {status!r} within {budget_s}s")


def _retire_accelerator(ga, arn) -> None:
    """Delete the accelerator when deployed and confirm it no longer describes."""
    try:
        _until_deployed(ga, arn, 600.0)
        ga.delete_accelerator(AcceleratorArn=arn)
    except ClientError as exc:
        if _err(exc) == "AcceleratorNotFoundException":
            return
        raise
    nap = 2.0
    for _ in range(10):
        try:
            ga.describe_accelerator(AcceleratorArn=arn)
        except ClientError as exc:
            if _err(exc) == "AcceleratorNotFoundException":
                return
            raise
        time.sleep(nap)
        nap = min(15.0, nap * 1.5)
    raise AssertionError("ten reads after the delete still found the accelerator")


def _own_bucket(ctx, s3) -> str:
    """A new bucket in the check's Region whose teardown empties and deletes it."""
    name = ctx.unique_name("sim2real-gaslash-")

    def _empty_and_delete() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                keys = [
                    {"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
                ]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if _err(exc) != "NoSuchBucket":
                raise

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return name


def _write_resources(s3, bucket) -> list:
    """The resources of the log-delivery PutObject statements in the bucket's policy."""
    found = []
    for st in json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]:
        actions = st.get("Action")
        actions = actions if isinstance(actions, list) else [actions]
        if st.get("Principal") == {"Service": "delivery.logs.amazonaws.com"} and actions == [
            "s3:PutObject"
        ]:
            res = st.get("Resource")
            found.extend(res if isinstance(res, list) else [res])
    return found


@tags("axis:rejection", "concern:negative-classes", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Enabling flow logs with no prefix is refused and grants the bucket nothing; the same call
    with the prefix "/" succeeds and grants delivery under a double slash before AWSLogs.
    """
    ga = ctx.client("globalaccelerator")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)

    accelerator = ga.create_accelerator(
        Name=ctx.unique_name("sim2real-behav-gaslash-"),
        IpAddressType="IPV4",
        Enabled=False,
        IdempotencyToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Accelerator"]
    arn = accelerator["AcceleratorArn"]
    ctx.on_cleanup(lambda: _retire_accelerator(ga, arn))
    _until_deployed(ga, arn, min(600.0, ctx.time_left() or 600.0))

    refusal = _refused(
        lambda: ga.update_accelerator_attributes(
            AcceleratorArn=arn, FlowLogsEnabled=True, FlowLogsS3Bucket=bucket
        )
    )
    assert refusal == ("InvalidArgumentException", "Flow logs prefix should not be empty."), (
        f"enabling flow logs toward {bucket!r} with no prefix answered {refusal!r}"
    )
    off = ga.describe_accelerator_attributes(AcceleratorArn=arn)["AcceleratorAttributes"]
    assert off["FlowLogsEnabled"] is False, f"the refused enable left the attributes at {off!r}"
    no_policy = _refused(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert no_policy[0] == "NoSuchBucketPolicy", (
        f"after the refused enable the bucket's policy read answered {no_policy!r}, expected "
        f"'NoSuchBucketPolicy' since nothing was granted"
    )

    ga.update_accelerator_attributes(
        AcceleratorArn=arn, FlowLogsEnabled=True, FlowLogsS3Bucket=bucket, FlowLogsS3Prefix="/"
    )
    paths = _write_resources(s3, bucket)
    assert paths == [f"arn:aws:s3:::{bucket}//AWSLogs/{ctx.account}/*"], (
        f"with the prefix '/' the delivery statement grants {paths!r}, expected a double slash "
        f"between the bucket and AWSLogs for this account"
    )
    attrs = ga.describe_accelerator_attributes(AcceleratorArn=arn)["AcceleratorAttributes"]
    assert (attrs["FlowLogsEnabled"], attrs["FlowLogsS3Bucket"], attrs["FlowLogsS3Prefix"]) == (
        True, bucket, "/"
    ), f"the accelerator's attributes read {attrs!r}, expected flow logs on for {bucket!r} under '/'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
