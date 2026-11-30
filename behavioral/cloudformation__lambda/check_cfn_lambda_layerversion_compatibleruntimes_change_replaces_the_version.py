"""cfn-lambda-layerversion-compatibleruntimes-change-replaces-the-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-layerversion-compatibleruntimes-change-replaces-the-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED_STACK = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "REVIEW_IN_PROGRESS",
})
_HANDLER = "def handler(event, context):\n    return {'answer': 42}\n"


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _await_stack(cfn, stack_id: str, accept, budget_s: float = 420.0) -> str:
    """Poll the stack by id every 3 s until its status is in ``accept``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _stack_status(cfn, stack_id)
        if status in accept:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    status = _stack_status(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status not in _SETTLED_STACK:
        _await_stack(cfn, stack_id, _SETTLED_STACK)
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _propose(ctx, cfn, stack: str, body: str) -> str:
    """CreateChangeSet of type CREATE for a new stack; the stack's delete is registered at once."""
    resp = cfn.create_change_set(
        StackName=stack, ChangeSetName=ctx.unique_name("sim2real-cs-"), ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    ctx.on_cleanup(lambda sid=resp["StackId"]: _remove_stack(cfn, sid))
    return resp["Id"]


def _settle_change_set(cfn, cs_arn: str, budget_s: float = 180.0) -> dict:
    """Poll DescribeChangeSet until CREATE_COMPLETE or FAILED; return the description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _validation_errors(cfn, cs_arn: str) -> list:
    """``(logical id, path, status, failure mode)`` of each VALIDATION_ERROR event, sorted."""
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_arn):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                rows.append((ev.get("LogicalResourceId"), ev.get("ValidationPath"),
                             ev.get("ValidationStatus"), ev.get("ValidationFailureMode")))
    return sorted(rows)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _layer_zip() -> bytes:
    """A layer archive holding one importable module under python/."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/runtime_marker.py", "MARK = 'layer-content'\n")
    return buf.getvalue()


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    """Remove every object of ``bucket``, then the bucket; only NoSuchBucket means done."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_layer_versions(lam, layer: str, numbers) -> None:
    """DeleteLayerVersion for each number; Lambda answers a missing version with success."""
    for number in numbers:
        lam.delete_layer_version(LayerName=layer, VersionNumber=number)


def _template(layer: str, bucket: str, key: str, runtimes: list) -> str:
    """One AWS::Lambda::LayerVersion built from the uploaded archive, tagged with ``runtimes``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Layer": {"Type": "AWS::Lambda::LayerVersion", "Properties": {
                "LayerName": layer, "Description": "runtime list probe",
                "Content": {"S3Bucket": bucket, "S3Key": key},
                "CompatibleRuntimes": runtimes}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing CompatibleRuntimes on an AWS::Lambda::LayerVersion is planned as a replacement that
    always recreates; executing it publishes the next layer version carrying the new runtime and
    removes the version the stack held before.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    layer = ctx.unique_name("sim2real-xsvc-layerrt-")
    bucket = ctx.unique_name("sim2real-xsvc-layerrt-")
    key = "layer.zip"

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": layer}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_layer_zip())
    # A replaced version a stack retains would outlive the stack: delete both numbers explicitly.
    ctx.on_cleanup(lambda: _drop_layer_versions(lam, layer, (1, 2)))

    first_cs = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-layerrt-"),
                        _template(layer, bucket, key, ["python3.12"]))
    first = _settle_change_set(cfn, first_cs)
    assert first["Status"] == "CREATE_COMPLETE", f"the create change set ended {first['Status']!r}"
    stack_id = first["StackId"]
    cfn.execute_change_set(ChangeSetName=first_cs)
    status = _await_stack(cfn, stack_id, _SETTLED_STACK - {"REVIEW_IN_PROGRESS"})
    assert status == "CREATE_COMPLETE", f"the layer stack ended {status!r}"
    first_arn = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Layer")["StackResourceDetail"]["PhysicalResourceId"]
    assert first_arn.rsplit(":", 1)[1] == "1", f"the stack's layer is version {first_arn!r}"
    v1 = lam.get_layer_version(LayerName=layer, VersionNumber=1)
    assert v1["CompatibleRuntimes"] == ["python3.12"], (
        f"version 1 lists runtimes {v1['CompatibleRuntimes']!r}"
    )

    update_cs = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-cs-"), ChangeSetType="UPDATE",
        TemplateBody=_template(layer, bucket, key, ["python3.13"]),
    )["Id"]
    update = _settle_change_set(cfn, update_cs)
    assert update["Status"] == "CREATE_COMPLETE", f"the update change set ended {update['Status']!r}"
    plan = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
             c["ResourceChange"]["Replacement"]) for c in update["Changes"]]
    assert plan == [("Modify", "Layer", "True")], f"the update plans {plan!r}"
    details = [(d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"]["RequiresRecreation"])
               for d in update["Changes"][0]["ResourceChange"]["Details"]]
    assert ("Properties", "CompatibleRuntimes", "Always") in details, (
        f"the change details do not mark CompatibleRuntimes as always recreating: {details!r}"
    )

    cfn.execute_change_set(ChangeSetName=update_cs)
    status = _await_stack(cfn, stack_id, {"UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
                                          "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED"})
    assert status == "UPDATE_COMPLETE", f"the runtime update ended {status!r}"
    second_arn = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Layer")["StackResourceDetail"]["PhysicalResourceId"]
    assert second_arn == first_arn.rsplit(":", 1)[0] + ":2", (
        f"after the update the stack holds {second_arn!r}, expected version 2 of the same layer"
    )
    v2 = lam.get_layer_version_by_arn(Arn=second_arn)
    assert (v2["Version"], v2["CompatibleRuntimes"]) == (2, ["python3.13"]), (
        f"version 2 reads back as {(v2['Version'], v2['CompatibleRuntimes'])!r}"
    )
    assert v2["Content"]["CodeSha256"] == v1["Content"]["CodeSha256"], (
        "the replacement version was built from different content than the original"
    )
    gone = _refusal(lambda: lam.get_layer_version(LayerName=layer, VersionNumber=1))
    assert gone == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the replaced version 1 still answers, or answered {gone!r}"
    )
    listed = [v["Version"] for page in lam.get_paginator("list_layer_versions").paginate(
        LayerName=layer) for v in page["LayerVersions"]]
    assert listed == [2], f"ListLayerVersions shows versions {listed!r}, expected only 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
