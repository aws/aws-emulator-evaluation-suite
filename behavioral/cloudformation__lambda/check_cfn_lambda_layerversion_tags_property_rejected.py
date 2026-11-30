"""cfn-lambda-layerversion-tags-property-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-layerversion-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_SETTLE_S = 420.0
_KEY = "layer/probe.zip"
_SOURCE = (
    "import layer_probe\n\n"
    "def handler(event, context):\n"
    "    return {'token': layer_probe.TOKEN}\n"
)


def _layer_zip(token: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/layer_probe.py", f"TOKEN = {token!r}\n")
    return buf.getvalue()


def _template(layer_name: str, function_name: str, bucket: str, layer_tags=None) -> str:
    """A layer from ``bucket`` and a function importing it; ``layer_tags`` adds a Tags property."""
    layer_props = {
        "LayerName": layer_name,
        "Description": "probe module",
        "CompatibleRuntimes": ["python3.13"],
        "Content": {"S3Bucket": bucket, "S3Key": _KEY},
    }
    if layer_tags is not None:
        layer_props["Tags"] = layer_tags
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Lib": {"Type": "AWS::Lambda::LayerVersion", "Properties": layer_props},
            "UserRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                },
            },
            "User": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["UserRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Layers": [{"Ref": "Lib"}],
                    "MemorySize": 128,
                    "Timeout": 10,
                },
            },
        },
    })


def _error(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _wait_stack(cfn, stack_id: str) -> str:
    """Poll to a settled status; REVIEW_IN_PROGRESS (an unexecuted change set) is settled."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "REVIEW_IN_PROGRESS" or not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_SETTLE_S:.0f}s")
        time.sleep(5)


def _wait_change_set(cfn, change_set_id: str) -> dict:
    deadline = time.monotonic() + 180.0
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after 180s")
        time.sleep(3)


def _failure_rows(cfn, stack_id: str) -> list:
    rows = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows += [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
                 for e in page["StackEvents"] if e["ResourceStatus"].endswith("FAILED")]
    return rows


def _validation_rows(cfn, change_set_id: str) -> list:
    """Sorted (logical id, validation name, status, failure mode, path) of the change set."""
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=change_set_id):
        rows += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
                  e.get("ValidationFailureMode"), e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
    return sorted(rows)


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    status = _wait_stack(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + _SETTLE_S
    while True:
        end = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if end == "DELETE_COMPLETE":
            return
        if not end.endswith("_IN_PROGRESS"):
            raise AssertionError(f"stack delete ended {end!r}: {_failure_rows(cfn, stack_id)!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"stack delete still {end!r} after {_SETTLE_S:.0f}s")
        time.sleep(5)


def _versions(lam, layer_name: str) -> list:
    out = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer_name):
        out += [v["Version"] for v in page["LayerVersions"]]
    return sorted(out)


def _drop_layer_versions(lam, layer_name: str) -> None:
    """Delete any version of this check's own layer still present after its stack is gone."""
    for version in _versions(lam, layer_name):
        lam.delete_layer_version(LayerName=layer_name, VersionNumber=version)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raises past budget."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """AWS::Lambda::LayerVersion takes no Tags: a stack declaring them fails change-set validation
    and publishes no layer, while the same stack without Tags ships a layer its function imports.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-lyrtag-src-")
    token = uuid.uuid4().hex

    create = {"Bucket": bucket}
    # us-east-1 is S3's default region, where CreateBucket refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_layer_zip(token))

    # Positive control: the stack without Tags on the layer.
    ok_layer = ctx.unique_name("sim2real-xsvc-lyrtag-ok-")
    ok_fn = ctx.unique_name("sim2real-xsvc-lyrtag-okfn-")
    ctx.on_cleanup(lambda: _drop_layer_versions(lam, ok_layer))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{ok_fn}"))
    ok_stack = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-lyrtag-okstk-"),
        TemplateBody=_template(ok_layer, ok_fn, bucket),
        Capabilities=["CAPABILITY_IAM"], Tags=[_TAG],
    )["StackId"]
    ctx.on_cleanup(lambda sid=ok_stack: _delete_stack(cfn, sid))
    status = _wait_stack(cfn, ok_stack)
    assert status == "CREATE_COMPLETE", (
        f"the untagged-layer stack ended {status!r}: {_failure_rows(cfn, ok_stack)!r}"
    )
    assert _versions(lam, ok_layer) == [1], (
        f"the untagged layer has versions {_versions(lam, ok_layer)!r}, expected [1]"
    )
    resp = lam.invoke(FunctionName=ok_fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the layer-importing invoke failed: {body!r}"
    assert body == {"token": token}, f"the function read {body!r} from its layer, expected {token!r}"

    # Break one thing: the identical stack with Tags on the layer.
    bad_layer = ctx.unique_name("sim2real-xsvc-lyrtag-bad-")
    ctx.on_cleanup(lambda: _drop_layer_versions(lam, bad_layer))
    bad = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-lyrtag-badstk-"),
        ChangeSetName=ctx.unique_name("sim2real-lyrtag-bad-"), ChangeSetType="CREATE",
        TemplateBody=_template(bad_layer, ctx.unique_name("sim2real-xsvc-lyrtag-badfn-"),
                               bucket, [_TAG]),
        Capabilities=["CAPABILITY_IAM"], Tags=[_TAG],
    )
    ctx.on_cleanup(lambda sid=bad["StackId"]: _delete_stack(cfn, sid))
    cs = _wait_change_set(cfn, bad["Id"])
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"the tagged-layer change set reads {(cs['Status'], cs['ExecutionStatus'])!r}, "
        f"expected ('FAILED', 'UNAVAILABLE')"
    )
    rows = _validation_rows(cfn, bad["Id"])
    want_rows = [("Lib", "PROPERTY_VALIDATION", "FAILED", "FAIL", "/Resources/Lib/Properties/Tags")]
    assert rows == want_rows, f"validation events {rows!r}, expected {want_rows!r}"
    got = _error(lambda: cfn.execute_change_set(ChangeSetName=bad["Id"]))
    want = ("InvalidChangeSetStatus",
            f"ChangeSet [{bad['Id']}] cannot be executed in its current status of [FAILED]")
    assert got == want, f"executing the failed change set answered {got!r}, expected {want!r}"

    # The effect is absent: the refused stack never ran and published no layer.
    status = cfn.describe_stacks(StackName=bad["StackId"])["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"the refused stack reads {status!r}"
    assert _versions(lam, bad_layer) == [], (
        f"the refused layer name has versions {_versions(lam, bad_layer)!r}, expected none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
