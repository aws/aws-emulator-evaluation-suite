"""deploy-cfn-lambda-layer-version-license-info-change-replaces-the-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lambda-layer-version-license-info-change-replaces-the-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_WAIT_S = 420.0
_FIRST_LICENSE = "MIT"
_SECOND_LICENSE = "Apache-2.0"
_MARK = "shared-module-from-layer"

_HANDLER = (
    "import layer_mark\n"
    "def handler(event, context):\n"
    "    return {'mark': layer_mark.MARK}\n"
)


def _refusal(call):
    """(code, message) of the error ``call`` must raise; returning normally fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _await_stack(ctx, cfn, stack_id: str) -> dict:
    """The stack once it leaves every *_IN_PROGRESS state."""
    limit = _bounded(ctx, _STACK_WAIT_S)
    deadline = time.monotonic() + limit
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {limit:.0f}s")
        time.sleep(5)


def _failed_events(cfn, stack_id: str) -> list:
    out = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out += [(e["LogicalResourceId"], e["ResourceStatus"]) for e in page["StackEvents"]
                if e["ResourceStatus"].endswith("_FAILED")]
    return out


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack and wait until CloudFormation reports DELETE_COMPLETE."""
    if _await_stack(ctx, cfn, stack_id)["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(ctx, cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}: {_failed_events(cfn, stack_id)!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/layer_mark.py", f"MARK = {_MARK!r}\n")
    return buf.getvalue()


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _template(fn: str, layer: str, bucket: str, license_info: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "ManagedPolicyArns": [
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"],
                },
            },
            "Shared": {
                "Type": "AWS::Lambda::LayerVersion",
                "Properties": {
                    "LayerName": layer,
                    "LicenseInfo": license_info,
                    "CompatibleRuntimes": ["python3.13"],
                    "Content": {"S3Bucket": bucket, "S3Key": "layer.zip"},
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Role", "Arn"]},
                    "Code": {"ZipFile": _HANDLER},
                    "Layers": [{"Ref": "Shared"}],
                    "Timeout": 10,
                },
            },
        },
        "Outputs": {"LayerVersionArn": {"Value": {"Ref": "Shared"}}},
    })


def _layer_arn(cfn, stack_id: str) -> str:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["LayerVersionArn"]


def _invoke_mark(lam, fn: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"{fn} raised while importing from its layer: {body!r}"
    return body


def _await_change_set(ctx, cfn, change_set_id: str) -> dict:
    limit = _bounded(ctx, 180.0)
    deadline = time.monotonic() + limit
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {limit:.0f}s")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Changing LicenseInfo on an AWS::Lambda::LayerVersion is a replacement: the change set says so,
    the update mints the next version and deletes the old one, and the function follows the new ARN.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-xsvc-lyrlic-")
    layer = ctx.unique_name("sim2real-xsvc-lyrlic-")
    stack = ctx.unique_name("sim2real-xsvc-lyrlic-stk-")
    bucket = ctx.unique_name("sim2real-xsvc-lyrlic-").lower()

    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="layer.zip", Body=_layer_zip())

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(fn, layer, bucket, _FIRST_LICENSE),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack_id))
    created = _await_stack(ctx, cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {created['StackStatus']!r}; failed resources {_failed_events(cfn, stack_id)!r}")

    first_arn = _layer_arn(cfn, stack_id)
    first_no = int(first_arn.rsplit(":", 1)[1])
    first = lam.get_layer_version(LayerName=layer, VersionNumber=first_no)
    assert first["LicenseInfo"] == _FIRST_LICENSE, f"version {first_no} license is {first.get('LicenseInfo')!r}"
    assert _invoke_mark(lam, fn) == {"mark": _MARK}, "the function did not import the layer's module"

    change_set_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-lic-"), ChangeSetType="UPDATE",
        TemplateBody=_template(fn, layer, bucket, _SECOND_LICENSE), Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cs = _await_change_set(ctx, cfn, change_set_id)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in cs["Changes"]}
    layer_change = changes.get("Shared")
    assert layer_change is not None, f"the change set does not name the layer, only {sorted(changes)!r}"
    assert (layer_change["Action"], layer_change["Replacement"]) == ("Modify", "True"), (
        f"a LicenseInfo change must be a replacement, the change set says "
        f"{(layer_change['Action'], layer_change['Replacement'])!r}")
    recreations = {(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                   for d in layer_change["Details"] if d["Target"]["Attribute"] == "Properties"}
    assert ("LicenseInfo", "Always") in recreations, (
        f"LicenseInfo is not reported as always requiring recreation: {sorted(recreations)!r}")

    cfn.execute_change_set(ChangeSetName=change_set_id)
    updated = _await_stack(ctx, cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"update ended {updated['StackStatus']!r}; failed resources {_failed_events(cfn, stack_id)!r}")

    second_arn = _layer_arn(cfn, stack_id)
    second_no = int(second_arn.rsplit(":", 1)[1])
    assert second_no == first_no + 1, (
        f"the replacement must publish the next version {first_no + 1}, the stack now holds {second_no}")
    second = lam.get_layer_version(LayerName=layer, VersionNumber=second_no)
    assert second["LicenseInfo"] == _SECOND_LICENSE, (
        f"version {second_no} license is {second.get('LicenseInfo')!r}, expected {_SECOND_LICENSE!r}")

    gone = _refusal(lambda: lam.get_layer_version(LayerName=layer, VersionNumber=first_no))
    want = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert gone == want, f"the replaced version {first_no} must be deleted, GetLayerVersion gave {gone!r}"

    attached = [entry["Arn"] for entry in lam.get_function_configuration(FunctionName=fn)["Layers"]]
    assert attached == [second_arn], (
        f"the function must follow the replacement to version {second_no}, it holds "
        f"{[a.rsplit(':', 1)[1] for a in attached]!r}")
    assert _invoke_mark(lam, fn) == {"mark": _MARK}, "the function lost its layer module after the update"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
