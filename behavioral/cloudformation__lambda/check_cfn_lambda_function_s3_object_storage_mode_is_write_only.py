"""cfn-lambda-function-s3-object-storage-mode-is-write-only."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-function-s3-object-storage-mode-is-write-only"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_KEY = "package/handler.zip"
_DESCRIPTION = "package copied from an S3 object"
_SOURCE = (
    "def handler(event, context):\n"
    "    return {'nonce': event['nonce'], 'packaged': 'from-s3'}\n"
)
_WAIT_S = 300.0


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("app.py", date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        zf.writestr(info, _SOURCE)
    return buf.getvalue()


def _template(fn_name: str, bucket: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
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
                    "Tags": [_TAG],
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Description": _DESCRIPTION,
                    "Runtime": "python3.13",
                    "Handler": "app.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"S3Bucket": bucket, "S3Key": _KEY, "S3ObjectStorageMode": "COPY"},
                    "Tags": [_TAG],
                },
            },
        },
    })


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _stack_gone(cfn, stack_id: str) -> None:
    """Delete the stack and wait until it reads DELETE_COMPLETE; any other end raises."""
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + _WAIT_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack teardown ended at {status!r}")
        time.sleep(3)


def _change_set(ctx, cfn, stack: str, body: str) -> tuple[str, str]:
    """Open a CREATE change set; returns (change set id, stack id) with the stack's delete registered."""
    resp = cfn.create_change_set(
        StackName=stack, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_IAM"], Tags=[_TAG],
    )
    ctx.on_cleanup(lambda sid=resp["StackId"]: _stack_gone(cfn, sid))
    return resp["Id"], resp["StackId"]


def _settled_change_set(cfn, cs_id: str) -> dict:
    deadline = time.monotonic() + _WAIT_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_WAIT_S:.0f}s")
        time.sleep(3)


def _settled_stack(cfn, stack_id: str) -> dict:
    deadline = time.monotonic() + _WAIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_WAIT_S:.0f}s")
        time.sleep(3)


def _validation_errors(cfn, cs_id: str) -> list[tuple]:
    """Each VALIDATION_ERROR event of the change set as (resource, name, path, status)."""
    found = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_id):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                found.append((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                              ev.get("ValidationPath"), ev.get("ValidationStatus")))
    return found


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raises past budget."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete the package bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _invoke(lam, fn: str, nonce: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"nonce": nonce}).encode())
    raw = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke failed: {resp.get('FunctionError')!r} {raw[:300]!r}"
    )
    return json.loads(raw)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Code.S3ObjectStorageMode is write-only on AWS::Lambda::Function: COPY is honoured, so the
    function keeps serving once its S3 object is deleted, yet CloudFormation's read of the
    resource for drift detection never returns the mode and the resource reads in sync.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-s3mode-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_package())

    fn = ctx.unique_name("sim2real-xsvc-s3mode-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    cs_id, stack_id = _change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-s3mode-"),
                                  _template(fn, bucket))
    cs = _settled_change_set(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"the change set ended {cs['Status']!r}: {_validation_errors(cfn, cs_id)!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs_id)
    stack = _settled_stack(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    first = _invoke(lam, fn, "before-delete")
    assert first == {"nonce": "before-delete", "packaged": "from-s3"}, (
        f"the S3-packaged handler answered {first!r}"
    )

    drift = cfn.detect_stack_resource_drift(
        StackName=stack_id, LogicalResourceId="Fn"
    )["StackResourceDrift"]
    actual = json.loads(drift["ActualProperties"])
    expected = json.loads(drift["ExpectedProperties"])
    assert actual.get("Description") == _DESCRIPTION, (
        f"the resource read must return readable properties; Description read {actual.get('Description')!r}"
    )
    assert "S3ObjectStorageMode" not in json.dumps(actual), (
        f"the resource read returned the write-only mode: Code={actual.get('Code')!r}"
    )
    assert "S3ObjectStorageMode" not in json.dumps(expected), (
        f"drift's expected properties kept the write-only mode: Code={expected.get('Code')!r}"
    )
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"a write-only property must not count as drift, status was "
        f"{drift['StackResourceDriftStatus']!r} with differences {drift.get('PropertyDifferences')!r}"
    )

    s3.delete_object(Bucket=bucket, Key=_KEY)
    got = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_KEY))
    assert got == ("404", "Not Found"), f"the package object should be gone, HeadObject gave {got!r}"
    # A configuration change retires the warm environment, so the next invoke loads the code anew.
    lam.update_function_configuration(FunctionName=fn, Environment={"Variables": {"PHASE": "two"}})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    second = _invoke(lam, fn, "after-delete")
    assert second == {"nonce": "after-delete", "packaged": "from-s3"}, (
        f"a COPY-mode function must keep serving after its S3 object is deleted, answered {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
