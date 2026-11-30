"""deploy-lambda-layerversion-arn-written-in-template-ignored-getatt-reports-minted-version."""
from __future__ import annotations

import io
import zipfile
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-layerversion-arn-written-in-template-ignored-getatt-reports-minted-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
def _settle(cfn, stack_id, accept=_SETTLED, budget_s=420.0):
    """Status of ``stack_id`` once it reaches one in ``accept``; raises when the budget runs out."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in accept:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _drop_stack(cfn, holder):
    """Delete the stack recorded in ``holder`` and wait for DELETE_COMPLETE; anything else raises."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    _settle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 600.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _deploy(ctx, cfn, name, body):
    """CreateStack ``body`` as ``name`` with its delete registered first; returns the StackId."""
    holder = {}
    ctx.on_cleanup(lambda h=holder: _drop_stack(cfn, h))
    holder["id"] = cfn.create_stack(
        StackName=name, TemplateBody=json.dumps(body), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    return holder["id"]


def _schema_failures(cfn, stack_id):
    """(logical id, path, validation name, status, failure mode) of each VALIDATION_ERROR event."""
    rows, token = [], None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cfn.describe_events(**kw)
        rows += [
            (e.get("LogicalResourceId"), e.get("ValidationPath"), e.get("ValidationName"),
             e.get("ValidationStatus"), e.get("ValidationFailureMode"))
            for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"
        ]
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _layer_zip(marker):
    """A layer archive whose python/ directory holds a module exposing ``MARKER``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/sim2real_marker.py", f"MARKER = {marker!r}\n")
    return buf.getvalue()


_SOURCE = (
    "import sim2real_marker\n"
    "def handler(event, context):\n"
    "    return {'marker': sim2real_marker.MARKER}\n"
)


def _template(layer_name, fn_name, bucket, key, forced_arn=None):
    """A layer from ``bucket``/``key``, a function using it, and the layer's GetAtt ARN as output;
    ``forced_arn`` writes the read-only LayerVersionArn into the template.
    """
    layer = {"Content": {"S3Bucket": bucket, "S3Key": key}, "LayerName": layer_name,
             "CompatibleRuntimes": ["python3.13"]}
    if forced_arn is not None:
        layer["LayerVersionArn"] = forced_arn
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Shared": {"Type": "AWS::Lambda::LayerVersion", "Properties": layer},
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Probe": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _SOURCE},
                "Layers": [{"Ref": "Shared"}]}},
        },
        "Outputs": {"SharedArn": {"Value": {"Fn::GetAtt": ["Shared", "LayerVersionArn"]}}},
    }


def _drop_bucket(s3, bucket):
    """Empty and delete ``bucket``; a bucket already gone is fine."""
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_layer_versions(lam, layer_name):
    """Delete every remaining version of this check's own layer."""
    pages = lam.get_paginator("list_layer_versions").paginate(LayerName=layer_name)
    for version in [v["Version"] for page in pages for v in page["LayerVersions"]]:
        lam.delete_layer_version(LayerName=layer_name, VersionNumber=version)


def _staged_bucket(ctx, s3, marker):
    """A tagged bucket of this check's holding the layer archive; returns (bucket, key)."""
    bucket = ctx.unique_name("sim2real-xsvc-lyr-").lower()[:63]
    # us-east-1 is the one region where CreateBucket refuses an explicit LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key="layer.zip", Body=_layer_zip(marker))
    return bucket, "layer.zip"


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane",
      "concern:negative-classes", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """LayerVersionArn is service-set: a value written in the template is ignored, Fn::GetAtt reports
    the minted version 1 ARN, the function runs with that layer and the written ARN does not exist.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    marker = ctx.unique_name("m-")
    bucket, key = _staged_bucket(ctx, s3, marker)

    layer_name = ctx.unique_name("sim2real-xsvc-lyr-")
    ctx.on_cleanup(lambda n=layer_name: _drop_layer_versions(lam, n))
    fn_name = ctx.unique_name("sim2real-xsvc-lyrfn-")
    stack = ctx.unique_name("sim2real-xsvc-lyr-st-")
    stack_id = _deploy(ctx, cfn, stack, _template(
        layer_name, fn_name, bucket, key,
        {"Fn::Sub": f"arn:${{AWS::Partition}}:lambda:${{AWS::Region}}:${{AWS::AccountId}}"
                    f":layer:{layer_name}:7"}))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack with a written LayerVersionArn ended {status!r}"
    failures = _schema_failures(cfn, stack_id)
    assert failures == [], f"the template's schema check flagged {failures!r}, expected nothing"
    partition = stack_id.split(":")[1]
    layer_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:layer:{layer_name}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    assert outputs["SharedArn"] == f"{layer_arn}:1", (
        f"GetAtt LayerVersionArn ends {outputs['SharedArn'].rsplit(':', 1)[-1]!r}, "
        f"expected the minted version 1 of this layer, not the written 7")

    version = lam.get_layer_version_by_arn(Arn=f"{layer_arn}:1")
    seen = (version["LayerVersionArn"], version["LayerArn"], version["Version"])
    assert seen == (f"{layer_arn}:1", layer_arn, 1), f"GetLayerVersionByArn read {seen!r}"
    got = _refusal(lambda: lam.get_layer_version_by_arn(Arn=f"{layer_arn}:7"))
    assert got == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"GetLayerVersionByArn on the written version 7 gave {got!r}")

    layers = [x["Arn"] for x in lam.get_function_configuration(FunctionName=fn_name)["Layers"]]
    assert layers == [f"{layer_arn}:1"], f"function Layers {len(layers)}, expected version 1 only"
    out = lam.invoke(FunctionName=fn_name, Payload=b"{}")
    assert "FunctionError" not in out, f"invoke failed: {out['Payload'].read()!r}"
    answer = json.loads(out["Payload"].read())
    assert answer == {"marker": marker}, f"handler read {answer!r} from the layer, expected {marker!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
