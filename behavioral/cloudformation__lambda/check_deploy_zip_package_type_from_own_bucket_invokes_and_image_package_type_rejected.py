"""deploy-zip-package-type-from-own-bucket-invokes-and-image-package-type-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-zip-package-type-from-own-bucket-invokes-and-image-package-type-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_HANDLER = """\
def handler(event, context):
    return {"echo": event.get("probe"), "package": "zip"}
"""


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _wait_budget(ctx, floor_s: float = 60.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 900.0) - 120.0)


def _settled_status(cfn, stack_id: str, budget_s: float) -> str:
    """Poll a stack until its status no longer ends in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str, budget_s: float = 300.0) -> None:
    """Delete a stack by id and wait for DELETE_COMPLETE; DELETE_FAILED raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settled_status(cfn, stack_id, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {status!r}, expected DELETE_COMPLETE")


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _template(function: str, package_type: str, bucket: str, key: str) -> str:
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
                },
            },
            "Packaged": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function,
                    "PackageType": package_type,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Timeout": 10,
                    "Code": {"S3Bucket": bucket, "S3Key": key},
                },
            },
        },
    })


def _not_found(lam, function: str):
    """(code, message) GetFunction answers; raises if the function exists."""
    try:
        found = lam.get_function(FunctionName=function)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"function {function!r} exists with PackageType "
        f"{found['Configuration'].get('PackageType')!r}"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:deploy", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A function declared with PackageType Zip and S3 code deploys, reports Zip and runs the code;
    the identical stack with PackageType Image rolls back and leaves no function.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-function.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-pkg-")
    key = "code/handler.zip"
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=key, Body=_archive())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))

    zip_fn = ctx.unique_name("sim2real-xsvc-pkgzip-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{zip_fn}"))
    zip_stack = cfn.create_stack(
        StackName=zip_fn,
        TemplateBody=_template(zip_fn, "Zip", bucket, key),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_teardown(lambda: _remove_stack(cfn, zip_stack), "ValidationError"))
    status = _settled_status(cfn, zip_stack, _wait_budget(ctx))
    assert status == "CREATE_COMPLETE", f"Zip stack ended in {status!r}, expected CREATE_COMPLETE"

    config = lam.get_function_configuration(FunctionName=zip_fn)
    assert config["PackageType"] == "Zip", f"PackageType was {config['PackageType']!r}, expected 'Zip'"
    probe = ctx.unique_name("probe-")
    answer = lam.invoke(FunctionName=zip_fn, Payload=json.dumps({"probe": probe}).encode())
    assert "FunctionError" not in answer, f"zip function raised: {answer['Payload'].read()!r}"
    body = json.loads(answer["Payload"].read())
    assert body == {"echo": probe, "package": "zip"}, (
        f"zip function returned {body!r}, expected the archive's handler to echo {probe!r}"
    )

    image_fn = ctx.unique_name("sim2real-xsvc-pkgimg-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{image_fn}"))
    image_stack = cfn.create_stack(
        StackName=image_fn,
        TemplateBody=_template(image_fn, "Image", bucket, key),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_teardown(lambda: _remove_stack(cfn, image_stack), "ValidationError"))
    status = _settled_status(cfn, image_stack, _wait_budget(ctx))
    assert status == "ROLLBACK_COMPLETE", (
        f"Image stack with S3 zip code ended in {status!r}, expected ROLLBACK_COMPLETE"
    )
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=image_stack)
    function_states = {
        e["ResourceStatus"]
        for page in pages
        for e in page["StackEvents"]
        if e["LogicalResourceId"] == "Packaged"
    }
    assert "CREATE_FAILED" in function_states, (
        f"the Image function's events were {sorted(function_states)!r}, expected a CREATE_FAILED"
    )
    image_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{image_fn}"
    got = _not_found(lam, image_fn)
    assert got == ("ResourceNotFoundException", f"Function not found: {image_arn}"), (
        f"GetFunction on the rolled-back Image function returned {got!r}"
    )

    _remove_stack(cfn, zip_stack, _wait_budget(ctx))
    zip_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{zip_fn}"
    got = _not_found(lam, zip_fn)
    assert got == ("ResourceNotFoundException", f"Function not found: {zip_arn}"), (
        f"GetFunction after deleting the Zip stack returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
