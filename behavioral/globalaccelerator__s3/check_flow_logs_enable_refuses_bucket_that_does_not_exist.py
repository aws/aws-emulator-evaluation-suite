"""flow-logs-enable-refuses-bucket-that-does-not-exist."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-logs-enable-refuses-bucket-that-does-not-exist"
GROUP = "flow-logs"
SERVICES = ["globalaccelerator", "s3"]

_PREFIX = "edge-flows"


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _deployed(ga, arn, budget_s: float) -> None:
    """Return once the accelerator reports DEPLOYED; raise after budget_s."""
    deadline = time.monotonic() + budget_s
    status, pause = None, 2.0
    while time.monotonic() < deadline:
        status = ga.describe_accelerator(AcceleratorArn=arn)["Accelerator"]["Status"]
        if status == "DEPLOYED":
            return
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)
    raise AssertionError(f"accelerator Status was still {status!r} after {budget_s}s")


def _drop_accelerator(ga, arn) -> None:
    """Delete the accelerator after its last change deploys, and read it absent."""
    try:
        _deployed(ga, arn, 600.0)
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
    raise AssertionError("the accelerator still describes after ten reads following its delete")


def _drop_bucket(s3, name) -> None:
    """Empty every version out of the bucket, then delete it."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            gone = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if gone:
                s3.delete_objects(Bucket=name, Delete={"Objects": gone})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if _code(exc) != "NoSuchBucket":
            raise


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Enabling flow logs toward a bucket name no one has created is refused and leaves flow logs
    off, with no bucket appearing under that name; the same call naming an existing bucket of the
    caller's turns them on.
    """
    ga = ctx.client("globalaccelerator")
    s3 = ctx.client("s3")
    missing = ctx.unique_name("sim2real-ganone-")
    # The destination is created before the accelerator so that it outlives it in teardown.
    bucket = ctx.unique_name("sim2real-gaown-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    accelerator = ga.create_accelerator(
        Name=ctx.unique_name("sim2real-behav-ganone-"),
        IpAddressType="IPV4",
        Enabled=False,
        IdempotencyToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Accelerator"]
    arn = accelerator["AcceleratorArn"]
    ctx.on_cleanup(lambda: _drop_accelerator(ga, arn))
    _deployed(ga, arn, min(600.0, ctx.time_left() or 600.0))

    code, message = _refusal(
        lambda: ga.update_accelerator_attributes(
            AcceleratorArn=arn, FlowLogsEnabled=True, FlowLogsS3Bucket=missing,
            FlowLogsS3Prefix=_PREFIX,
        )
    )
    assert (code, message) == (
        "InvalidArgumentException",
        "Looks like your S3 bucket has some permissions issue or does not exist.",
    ), (
        f"enabling flow logs toward the absent bucket {missing!r} was refused with "
        f"{code!r}: {message!r}"
    )

    after = ga.describe_accelerator_attributes(AcceleratorArn=arn)["AcceleratorAttributes"]
    assert after["FlowLogsEnabled"] is False, (
        f"the refused enable still left FlowLogsEnabled={after['FlowLogsEnabled']!r}: {after!r}"
    )
    assert after.get("FlowLogsS3Bucket") in (None, ""), (
        f"the refused enable recorded FlowLogsS3Bucket={after.get('FlowLogsS3Bucket')!r}"
    )
    head = _refusal(lambda: s3.head_bucket(Bucket=missing))
    assert head[0] == "404", (
        f"HeadBucket on {missing!r} after the refusal answered {head!r}, expected '404'"
    )

    # Positive control: an existing bucket of the caller's is accepted by the identical call.
    ga.update_accelerator_attributes(
        AcceleratorArn=arn, FlowLogsEnabled=True, FlowLogsS3Bucket=bucket, FlowLogsS3Prefix=_PREFIX,
    )
    enabled = ga.describe_accelerator_attributes(AcceleratorArn=arn)["AcceleratorAttributes"]
    assert (enabled["FlowLogsEnabled"], enabled["FlowLogsS3Bucket"]) == (True, bucket), (
        f"after enabling toward the existing bucket {bucket!r} the attributes read {enabled!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
