"""deploy-lambda-code-s3key-update-swaps-code-and-stays-out-of-drift-properties."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-code-s3key-update-swaps-code-and-stays-out-of-drift-properties"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _package(build: str) -> bytes:
    """A deterministic zip holding index.py whose handler names ``build``."""
    source = f"def handler(event, context):\n    return {{'build': {build!r}}}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        entry = zipfile.ZipInfo("index.py", date_time=(1980, 1, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        zf.writestr(entry, source)
    return buf.getvalue()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _template(fn_name: str, bucket: str, key: str) -> str:
    return json.dumps({
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "ManagedPolicyArns": [
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
                    ],
                    "Tags": _LABEL,
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Timeout": 15,
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"S3Bucket": bucket, "S3Key": key},
                    "Tags": _LABEL,
                },
            },
        },
        "Outputs": {"FnArn": {"Value": {"Fn::GetAtt": ["Fn", "Arn"]}}},
    })


def _settle(cf, stack_id: str, *, budget_s: float = 420.0) -> dict:
    """Poll the stack until no operation is in progress; return its description."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack by id and require DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    final = _settle(cf, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {final!r}")


def _role_not_yet_usable(cf, stack_id: str) -> bool:
    """True when the function failed only because its new role was not yet assumable."""
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for ev in page["StackEvents"]:
            if ev["LogicalResourceId"] == "Fn" and ev["ResourceStatus"] == "CREATE_FAILED":
                return "assumed" in (ev.get("ResourceStatusReason") or "")
    return False


def _create_stack(ctx, cf, body: str, *, tries: int = 4):
    """Create the stack; a rollback caused only by IAM propagation starts a fresh stack."""
    for attempt in range(tries):
        stack_id = cf.create_stack(
            StackName=ctx.unique_name("sim2real-xsvc-s3key-"), TemplateBody=body,
            Capabilities=["CAPABILITY_IAM"], Tags=_LABEL,
        )["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
        stack = _settle(cf, stack_id)
        if stack["StackStatus"] == "CREATE_COMPLETE":
            return stack_id, stack
        if attempt + 1 == tries or not _role_not_yet_usable(cf, stack_id):
            raise AssertionError(f"stack create ended {stack['StackStatus']!r}")
        _remove_stack(cf, stack_id)
        time.sleep(2 ** attempt * 5)
    raise AssertionError("unreachable")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _reap_log_group(logs, name: str, *, quiet_reads: int = 3, budget_s: float = 150.0) -> None:
    """Delete ``name`` until it stays absent for ``quiet_reads`` reads; a late flush recreates it."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < quiet_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < quiet_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(5)


def _invoke(lam, fn_name: str) -> dict:
    resp = lam.invoke(FunctionName=fn_name, Payload=b"{}")
    body = resp["Payload"].read()
    assert "FunctionError" not in resp, f"invoke reported {resp.get('FunctionError')!r}: {body!r}"
    return json.loads(body)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A function deployed from Code.S3Key runs that object, and changing S3Key updates it in place;
    the write-only Code stays out of drift detection's expected and actual properties.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-function-code.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-xsvc-s3key-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})

    first, second = _package("first"), _package("second")
    s3.put_object(Bucket=bucket, Key="build/first.zip", Body=first)
    s3.put_object(Bucket=bucket, Key="build/second.zip", Body=second)

    fn_name = ctx.unique_name("sim2real-xsvc-s3key-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))

    stack_id, stack = _create_stack(ctx, cf, _template(fn_name, bucket, "build/first.zip"))
    fn_arn = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["FnArn"]
    assert fn_arn == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}", (
        f"GetAtt Fn.Arn has an unexpected shape: {fn_arn.split(':')[:6]!r}")

    assert _invoke(lam, fn_name) == {"build": "first"}, "the first S3 object's handler did not run"
    sha_first = lam.get_function_configuration(FunctionName=fn_name)["CodeSha256"]
    assert sha_first == _sha256_b64(first), (
        f"CodeSha256 {sha_first!r} is not the digest of the first object {_sha256_b64(first)!r}")

    drift = cf.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Fn")
    record = drift["StackResourceDrift"]
    assert record["StackResourceDriftStatus"] == "IN_SYNC", (
        f"drift status {record['StackResourceDriftStatus']!r}, expected IN_SYNC")
    expected = json.loads(record["ExpectedProperties"])
    actual = json.loads(record["ActualProperties"])
    assert expected.get("Handler") == "index.handler" and actual.get("Handler") == "index.handler", (
        f"drift properties lack the templated Handler: {expected.get('Handler')!r}, "
        f"{actual.get('Handler')!r}")
    # Every Code member is write-only, so nothing of it survives into either property set.
    assert expected.get("Code", {}) == {} and actual.get("Code", {}) == {}, (
        f"write-only Code members appear in drift properties: expected {expected.get('Code')!r}, "
        f"actual {actual.get('Code')!r}")

    cf.update_stack(StackName=stack_id, TemplateBody=_template(fn_name, bucket, "build/second.zip"),
                    Capabilities=["CAPABILITY_IAM"], Tags=_LABEL)
    updated = _settle(cf, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"S3Key update ended {updated['StackStatus']!r}")

    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Fn")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == fn_name, "the S3Key change replaced the function instead of updating it"
    assert _invoke(lam, fn_name) == {"build": "second"}, "the second S3 object's handler did not run"
    sha_second = lam.get_function_configuration(FunctionName=fn_name)["CodeSha256"]
    assert sha_second == _sha256_b64(second), (
        f"CodeSha256 {sha_second!r} is not the digest of the second object {_sha256_b64(second)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
