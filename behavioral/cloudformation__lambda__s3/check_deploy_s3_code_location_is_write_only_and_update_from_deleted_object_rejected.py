"""deploy-s3-code-location-is-write-only-and-update-from-deleted-object-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3-code-location-is-write-only-and-update-from-deleted-object-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda", "s3"]

_STACK_S = 360.0
_LABEL = {"Key": "sim2real", "Value": CHECK}
_FIRST_KEY = "pkg/v1.zip"
_SECOND_KEY = "pkg/v2.zip"


def _package(revision: str) -> bytes:
    src = (
        "def handler(event, context):\n"
        f"    return {{'revision': '{revision}', 'echo': event.get('echo')}}\n"
    )
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", src)
    return raw.getvalue()


def _template(fn_name: str, bucket: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "PkgRole": {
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
                    "Tags": [_LABEL],
                },
            },
            "PkgFn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "app.handler",
                    "Role": {"Fn::GetAtt": ["PkgRole", "Arn"]},
                    "Code": {"S3Bucket": bucket, "S3Key": _FIRST_KEY},
                    "Tags": [_LABEL],
                },
            },
        },
    })


def _refusal_of(call):
    """(code, message) of the refused ``call``; acceptance raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call should have been refused but returned {result!r}")


def _rest(cfn, sid: str) -> dict:
    deadline = time.monotonic() + _STACK_S
    while True:
        cur = cfn.describe_stacks(StackName=sid)["Stacks"][0]
        if not cur["StackStatus"].endswith("_IN_PROGRESS"):
            return cur
        if time.monotonic() > deadline:
            raise AssertionError(f"stack held {cur['StackStatus']!r} beyond {_STACK_S}s")
        time.sleep(3)


def _stack_gone(cfn, ref: dict) -> None:
    """Delete the stack, waiting to DELETE_COMPLETE; any other terminal status raises."""
    sid = ref.get("sid")
    if not sid:
        return
    if cfn.describe_stacks(StackName=sid)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=sid)
    end = _rest(cfn, sid)
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end['StackStatus']!r}: {end.get('StackStatusReason')!r}")


def _bucket_gone(s3, bucket: str) -> None:
    """Empty the code bucket and delete it; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _call(lam, fn_name: str, echo: str) -> dict:
    out = lam.invoke(FunctionName=fn_name, Payload=json.dumps({"echo": echo}).encode())
    text = out["Payload"].read().decode()
    assert "FunctionError" not in out, f"invoke failed with {out.get('FunctionError')!r}: {text!r}"
    return json.loads(text)


def _code_drift(cfn, sid: str) -> tuple[str, object]:
    d = cfn.detect_stack_resource_drift(StackName=sid, LogicalResourceId="PkgFn")["StackResourceDrift"]
    return d["StackResourceDriftStatus"], json.loads(d["ActualProperties"]).get("Code", "absent")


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
    """A function deployed from Code.S3Bucket/S3Key keeps running after the object is deleted,
    drift never reads the write-only location back, and re-pointing at the missing key is refused.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-codesrc-")
    fn_name = ctx.unique_name("sim2real-xsvc-s3code-")
    ref: dict = {}

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _bucket_gone(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_LABEL]})
    s3.put_object(Bucket=bucket, Key=_FIRST_KEY, Body=_package("one"))

    ctx.on_cleanup(lambda: _stack_gone(cfn, ref))
    ref["sid"] = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-s3codestk-"), TemplateBody=_template(fn_name, bucket),
        Capabilities=["CAPABILITY_IAM"], Tags=[_LABEL],
    )["StackId"]
    made = _rest(cfn, ref["sid"])
    assert made["StackStatus"] == "CREATE_COMPLETE", f"create ended {made['StackStatus']!r}: {made.get('StackStatusReason')!r}"

    echo = ctx.unique_name("e-")
    assert _call(lam, fn_name, echo) == {"revision": "one", "echo": echo}, "the S3 package did not run as uploaded"
    status, code = _code_drift(cfn, ref["sid"])
    assert (status, code) == ("IN_SYNC", {}), f"drift read gave {status!r} with Code {code!r}; expected IN_SYNC and {{}}"

    # The package was copied at create: the source object is no longer needed.
    s3.delete_object(Bucket=bucket, Key=_FIRST_KEY)
    missing = _refusal_of(lambda: s3.head_object(Bucket=bucket, Key=_FIRST_KEY))
    assert missing == ("404", "Not Found"), f"HeadObject on the deleted package answered {missing!r}"
    sha = lam.get_function_configuration(FunctionName=fn_name)["CodeSha256"]
    assert _call(lam, fn_name, echo) == {"revision": "one", "echo": echo}, "deleting the source object broke the function"

    got = _refusal_of(lambda: lam.update_function_code(FunctionName=fn_name, S3Bucket=bucket, S3Key=_FIRST_KEY))
    want = (
        "InvalidParameterValueException",
        "Error occurred while GetObject. S3 Error Code: NoSuchKey. S3 Error Message: The specified key does not exist.",
    )
    assert got == want, f"UpdateFunctionCode from the deleted key answered {got!r}, expected {want!r}"
    same = lam.get_function_configuration(FunctionName=fn_name)["CodeSha256"]
    assert same == sha, "the refused update changed CodeSha256"

    # Legal neighbour: an object that exists updates the code.
    s3.put_object(Bucket=bucket, Key=_SECOND_KEY, Body=_package("two"))
    lam.update_function_code(FunctionName=fn_name, S3Bucket=bucket, S3Key=_SECOND_KEY)
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert _call(lam, fn_name, echo) == {"revision": "two", "echo": echo}, "the update from the second key did not take"
    status, code = _code_drift(cfn, ref["sid"])
    assert (status, code) == ("IN_SYNC", {}), (
        f"after re-pointing the code outside the stack drift gave {status!r} with Code {code!r}"
    )

    cfn.delete_stack(StackName=ref["sid"])
    end = _rest(cfn, ref["sid"])
    assert end["StackStatus"] == "DELETE_COMPLETE", f"delete ended {end['StackStatus']!r}"
    gone = _refusal_of(lambda: lam.get_function(FunctionName=fn_name))
    assert gone == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}",
    ), f"GetFunction after the stack delete answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
