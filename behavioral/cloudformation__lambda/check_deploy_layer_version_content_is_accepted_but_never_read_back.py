"""deploy-layer-version-content-is-accepted-but-never-read-back."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-layer-version-content-is-accepted-but-never-read-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_KEY = "layer/helpers.zip"


def _archive() -> bytes:
    """A small layer archive with a fixed timestamp, so its digest depends only on its content."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("python/layer_helpers.py", date_time=(2020, 1, 1, 0, 0, 0))
        zf.writestr(info, "def triple(n):\n    return 3 * n\n")
    return buf.getvalue()


def _template(layer_name: str, bucket: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Layer": {"Type": "AWS::Lambda::LayerVersion", "Properties": {
            "LayerName": layer_name, "Description": "helpers for python",
            "CompatibleRuntimes": ["python3.13"],
            "Content": {"S3Bucket": bucket, "S3Key": _KEY}}}},
        "Outputs": {"LayerArn": {"Value": {"Ref": "Layer"}}},
    })


def _idle(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """The stack status once nothing is in progress."""
    cutoff = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("IN_PROGRESS"):
            return status
        if time.monotonic() > cutoff:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(5)


def _drop(cfn, stack_id: str) -> None:
    """Delete the stack, raising unless it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    end = _idle(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove the archive and the bucket; a missing bucket counts as gone."""
    try:
        s3.delete_object(Bucket=bucket, Key=_KEY)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drift(cfn, stack_id: str) -> dict:
    """Run drift detection on the Layer resource and return its drift record."""
    return cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Layer")["StackResourceDrift"]


def _code_of(fn) -> tuple:
    """``(code, message)`` raised by ``fn``; returning normally raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {out!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AWS::Lambda::LayerVersion Content is write-only: Lambda stores exactly the archive given, yet
    a drift read of the resource carries no Content while its other properties are read back.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-layersrc-").lower()[:63]
    layer_name = ctx.unique_name("sim2real-xsvc-wolayer-")
    stack = ctx.unique_name("sim2real-xsvc-wolayerstk-")
    archive = _archive()

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=archive)

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(layer_name, bucket),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop(cfn, sid))
    status = _idle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"

    layer_arn = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"][0]["OutputValue"]
    version = lam.get_layer_version_by_arn(Arn=layer_arn)
    want_sha = base64.b64encode(hashlib.sha256(archive).digest()).decode()
    got = (version["Content"]["CodeSha256"], version["Content"]["CodeSize"])
    assert got == (want_sha, len(archive)), (
        f"stored layer content (CodeSha256, CodeSize) is {got!r}, expected {(want_sha, len(archive))!r}")
    assert version["CompatibleRuntimes"] == ["python3.13"], (
        f"CompatibleRuntimes reads back as {version['CompatibleRuntimes']!r}")

    record = _drift(cfn, stack_id)
    assert record["StackResourceDriftStatus"] == "IN_SYNC", (
        f"drift status of the untouched layer is {record['StackResourceDriftStatus']!r}, expected IN_SYNC")
    expected = json.loads(record["ExpectedProperties"])
    actual = json.loads(record["ActualProperties"])
    assert "Content" not in actual, f"drift ActualProperties carries Content: keys {sorted(actual)!r}"
    assert "Content" not in expected, f"drift ExpectedProperties carries Content: keys {sorted(expected)!r}"
    for side, props in (("expected", expected), ("actual", actual)):
        seen = (props.get("CompatibleRuntimes"), props.get("Description"))
        assert seen == (["python3.13"], "helpers for python"), (
            f"drift {side} CompatibleRuntimes/Description are {seen!r}")

    _drop(cfn, stack_id)
    gone = _code_of(lambda: lam.get_layer_version_by_arn(Arn=layer_arn))
    assert gone == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"GetLayerVersionByArn after the stack delete returned {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
