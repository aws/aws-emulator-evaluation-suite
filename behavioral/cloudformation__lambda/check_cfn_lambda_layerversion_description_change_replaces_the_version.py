"""cfn-lambda-layerversion-description-change-replaces-the-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-layerversion-description-change-replaces-the-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_OP_S = 600.0  # a layer stack create, update or delete, or a change set computing
_KEY = "content/layer.zip"


def _archive() -> bytes:
    """A layer zip holding one Python module under python/."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/layer_marker.py", "MARK = 'layer content'\n")
    return buf.getvalue()


def _layer_template(layer_name: str, bucket: str, description: str) -> str:
    """One AWS::Lambda::LayerVersion with ``description``, its content read from ``bucket``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Layer": {"Type": "AWS::Lambda::LayerVersion", "Properties": {
            "LayerName": layer_name, "Description": description,
            "CompatibleRuntimes": ["python3.13"],
            "Content": {"S3Bucket": bucket, "S3Key": _KEY}}}},
    })


def _poll(read, done, what: str):
    """Call ``read()`` every 3 s until ``done`` holds on its result; raise at the bound."""
    stop = time.monotonic() + _OP_S
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {_OP_S:.0f}s; last {value!r}")
        time.sleep(3)


def _stack_state(cfn, stack_id: str) -> str:
    return _poll(lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                 lambda s: not s.endswith("_IN_PROGRESS"), "stack settled")


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and require DELETE_COMPLETE; a gone stack returns at once."""
    if _stack_state(cfn, stack_id) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _stack_state(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"layer stack delete ended {final!r}")


def _versions(lam, layer_name: str) -> list[tuple]:
    """(version number, description) of every version of the layer, ascending."""
    pages = lam.get_paginator("list_layer_versions").paginate(LayerName=layer_name)
    return sorted((v["Version"], v.get("Description"))
                  for page in pages for v in page["LayerVersions"])


def _drop_versions(lam, layer_name: str) -> None:
    """Delete whatever versions of the layer remain."""
    for number, _ in _versions(lam, layer_name):
        lam.delete_layer_version(LayerName=layer_name, VersionNumber=number)


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete the content bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _failure(call) -> tuple:
    """(code, message) ``call`` raises; a normal return fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to fail, it returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Description is create-only on AWS::Lambda::LayerVersion: a change set editing it plans a
    replacement, and executing it publishes a new version and deletes the old one.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-lyrdesc-")
    layer_name = ctx.unique_name("sim2real-xsvc-lyrdesc-")
    stack = ctx.unique_name("sim2real-xsvc-lyrdesc-")
    first, second = "sim2real layer description one", "sim2real layer description two"

    # us-east-1 is S3's default location and refuses an explicit LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": stack}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_archive())
    # Runs after the stack delete: removes any version the stack left behind.
    ctx.on_cleanup(lambda n=layer_name: _drop_versions(lam, n))

    stack_id = cfn.create_stack(StackName=stack, Tags=[{"Key": "sim2real", "Value": stack}],
                                TemplateBody=_layer_template(layer_name, bucket, first))["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _stack_state(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"layer stack create ended {status!r}"
    assert _versions(lam, layer_name) == [(1, first)], (
        f"layer versions after create: {_versions(lam, layer_name)!r}")
    old_arn = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Layer")[
        "StackResourceDetail"]["PhysicalResourceId"]

    change_set = ctx.unique_name("sim2real-xsvc-lyrdesc-cs-")
    cs_id = cfn.create_change_set(StackName=stack_id, ChangeSetName=change_set,
                                  ChangeSetType="UPDATE",
                                  TemplateBody=_layer_template(layer_name, bucket, second))["Id"]
    planned = _poll(lambda: cfn.describe_change_set(ChangeSetName=cs_id),
                    lambda d: not d["Status"].startswith("CREATE_P") and d["Status"] != "CREATE_IN_PROGRESS",
                    "change set computed")
    assert planned["Status"] == "CREATE_COMPLETE", f"change set ended {planned['Status']!r}"
    plan = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"].get("Replacement"),
             sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                    for d in c["ResourceChange"].get("Details", [])))
            for c in planned["Changes"]]
    want_plan = [("Layer", "Modify", "True", [("Description", "Always")])]
    assert plan == want_plan, f"planned changes: expected {want_plan!r}, got {plan!r}"
    # Planning alone changes nothing on the layer.
    assert _versions(lam, layer_name) == [(1, first)], (
        f"layer versions after planning: {_versions(lam, layer_name)!r}")

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _stack_state(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"executing the change set ended {status!r}"
    assert _versions(lam, layer_name) == [(2, second)], (
        f"layer versions after replacement: {_versions(lam, layer_name)!r}, "
        f"expected only version 2 with the new description")
    new_arn = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Layer")[
        "StackResourceDetail"]["PhysicalResourceId"]
    live = lam.get_layer_version(LayerName=layer_name, VersionNumber=2)["LayerVersionArn"]
    assert (new_arn == live, new_arn != old_arn) == (True, True), (
        f"physical id after replacement: matches version 2={new_arn == live}, "
        f"differs from the old one={new_arn != old_arn}")
    old = _failure(lambda: lam.get_layer_version(LayerName=layer_name, VersionNumber=1))
    want_old = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert old == want_old, f"reading the replaced version 1: expected {want_old!r}, got {old!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
