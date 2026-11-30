"""layer-from-s3-is-mounted-under-opt-for-a-function."""

from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-from-s3-is-mounted-under-opt-for-a-function"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]

#: A real Lambda handler body (Apache-2.0), copied byte-for-byte so the assertions below compare
#: digests of these exact, uploaded bytes.
_ASSET_INDEX_PY = '''import boto3
import os


def lambda_handler(event, context):
    ec2_client = boto3.client("ec2")
    ssm_client = boto3.client("ssm")

    try:
        auto_scaling_group_name = os.environ.get("AUTO_SCALING_GROUP_NAME")
        if not auto_scaling_group_name and "autoScalingGroupName" in event:
            auto_scaling_group_name = event.get("autoScalingGroupName")

        if not auto_scaling_group_name:
            return {
                "statusCode": 400,
                "error": "Missing required parameter: AUTO_SCALING_GROUP_NAME",
            }

        ssm_parameter_name = os.environ.get("SSM_PARAMETER_NAME")
        if not ssm_parameter_name:
            return {
                "statusCode": 400,
                "error": "Missing required environment variable: SSM_PARAMETER_NAME",
            }

        # Collect all instances with pagination
        instance_ids = []
        next_token = None

        while True:
            # If we have a next token, include it in the API call
            if next_token:
                response = ec2_client.describe_instances(
                    Filters=[
                        {
                            "Name": "tag:aws:autoscaling:groupName",
                            "Values": [auto_scaling_group_name],
                        }
                    ],
                    NextToken=next_token,
                )
            else:
                response = ec2_client.describe_instances(
                    Filters=[
                        {
                            "Name": "tag:aws:autoscaling:groupName",
                            "Values": [auto_scaling_group_name],
                        }
                    ]
                )

            # Add the instance IDs from this page to our collection
            for reservation in response["Reservations"]:
                for instance in reservation["Instances"]:
                    instance_ids.append(instance["InstanceId"])

            # Check if there are more pages
            if "NextToken" in response:
                next_token = response["NextToken"]
            else:
                break

        print(
            f"Found {len(instance_ids)} instances in Auto Scaling group {auto_scaling_group_name}"
        )

        instance_ids_string = ", ".join(instance_ids) if instance_ids else ""

        ssm_client.put_parameter(
            Name=ssm_parameter_name,
            Value=instance_ids_string,
            Type="String",
            Overwrite=True,
        )

        return {
            "statusCode": 200,
            "message": f"Successfully updated SSM Parameter {ssm_parameter_name} with {len(instance_ids)} instance IDs",
            "instanceIds": instance_ids,
        }

    except Exception as e:
        print(f"Error: {str(e)}")
        return {"statusCode": 500, "error": str(e)}
'''

_HANDLER = '''
import hashlib
import os

import layer_marker


def handler(event, context):
    with open("/opt/index.py", "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    return {"marker": layer_marker.MARKER, "opt": sorted(os.listdir("/opt")), "sha256": digest}
'''


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "plane:data", "dp:api")
def run(ctx) -> None:
    """A layer published from an S3 object is extracted under /opt in the function's sandbox: its
    python/ directory joins the import path, and the archive's root-level file holds the exact
    uploaded bytes.
    """
    lam = ctx.client("lambda")
    s3, bucket = _bucket(ctx)
    archive = _zip({"index.py": _ASSET_INDEX_PY,
                    "python/layer_marker.py": "MARKER = 'mounted-from-s3'\n"})
    s3.put_object(Bucket=bucket, Key="layer.zip", Body=archive)
    name = _layer_name(ctx)
    pub = lam.publish_layer_version(LayerName=name, Content={"S3Bucket": bucket, "S3Key": "layer.zip"},
                                    CompatibleRuntimes=["python3.12"])

    fn = _function(ctx, _role(ctx), _HANDLER, [pub["LayerVersionArn"]])
    layers = lam.get_function_configuration(FunctionName=fn).get("Layers")
    assert layers == [{"Arn": pub["LayerVersionArn"], "CodeSize": len(archive)}], (
        f"the function must list the layer version ARN with its CodeSize {len(archive)}; it lists "
        f"{layers!r}"
    )

    out = _invoke(ctx, fn)
    assert out.get("marker") == "mounted-from-s3", (
        f"the layer's python/ directory must be importable; the handler saw {out!r}"
    )
    assert out.get("opt") == ["index.py", "python"], (
        f"/opt must hold exactly the archive's top-level entries ['index.py', 'python']; it holds "
        f"{out.get('opt')!r}"
    )
    want = hashlib.sha256(_ASSET_INDEX_PY.encode()).hexdigest()
    assert out.get("sha256") == want, (
        f"/opt/index.py must be the uploaded bytes (sha256 {want!r}); the handler read "
        f"{out.get('sha256')!r}"
    )


def _zip(files):
    """A deterministic-enough deflated zip of {name: text}, built in-process (no asset bucket)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _teardown(undo, *not_found):
    """Run undo(); a failed delete raises, except for one of undo's own not_found codes."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if any(code == a or code.endswith(a) for a in not_found):
                return
            raise
    return run_undo


def _bucket(ctx, *, region=None, versioned=False):
    """Create a uniquely named bucket in *region* (default ctx.region), register its emptying delete."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-lyr-")
    kwargs = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kwargs)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return s3, name


def _drop_bucket(s3, name):
    """Delete every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=name, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=name)


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup.

    Registered before the first publish, so a publish that succeeds and a later assertion that fails
    still leave nothing behind. Lists versions afresh at cleanup time: the check may have published
    or deleted versions since.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                _teardown(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v), "ResourceNotFoundException")()

    ctx.on_cleanup(_drop)
    return name


def _role(ctx):
    """A role Lambda may assume, with basic logging, deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-lyr-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

    def _drop():
        _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_drop)
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    return arn


def _function(ctx, role_arn, source, layers):
    """Create a python3.12 function over *source* with *layers*, wait for Active, return its name.

    The log group is reaped in a LOOP (registered before the create, so LIFO runs it after the
    function delete): a buffered stream can flush after the delete and recreate the group.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + 120.0
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip({"app.py": source})}, Layers=layers, Timeout=30,
            )
            break
        except ClientError as exc:
            # A fresh role is not assumable at once; this specific refusal is retried, nothing else.
            msg = str(exc)
            if (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in msg and time.monotonic() < deadline):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return name


def _reap_log_group(ctx, group):
    """Delete a Lambda log group until repeated reads find it absent; raise if it never converges.

    One delete is one round, not a teardown: a stream buffered by an invocation that already returned
    can flush after the function delete and recreate the group. Two consecutive absent reads end it.
    """
    logs = ctx.client("logs")

    def _present():
        found = logs.describe_log_groups(logGroupNamePrefix=group).get("logGroups") or []
        return any(g["logGroupName"] == group for g in found)

    deadline = time.monotonic() + 45.0
    absent_reads = 0
    while time.monotonic() < deadline:
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")()
        time.sleep(5)
        absent_reads = 0 if _present() else absent_reads + 1
        if absent_reads >= 2:
            return
    raise AssertionError(f"log group {group} kept reappearing for 45s")


def _invoke(ctx, name):
    """Invoke synchronously; fail with the handler's own error when FunctionError is set."""
    resp = ctx.client("lambda").invoke(FunctionName=name)
    body = resp["Payload"].read()
    assert "FunctionError" not in resp, (
        f"the handler raised ({resp.get('FunctionError')!r}): {body[:500]!r}"
    )
    return json.loads(body)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
