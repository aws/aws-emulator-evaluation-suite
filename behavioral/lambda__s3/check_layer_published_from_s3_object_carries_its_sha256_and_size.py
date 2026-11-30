"""layer-published-from-s3-object-carries-its-sha256-and-size."""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-published-from-s3-object-carries-its-sha256-and-size"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]

#: Real Lambda handler code (Apache-2.0), zipped in-process and uploaded as a plain archive; the
#: assertions compare digests of these exact bytes, so it must stay verbatim.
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

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A layer published from an S3 object reports, in Content, the base64 SHA-256 and byte size of
    the exact object Lambda read — on the publish response itself and identically on the independent
    GetLayerVersion read.
    """
    lam = ctx.client("lambda")
    s3, bucket = _bucket(ctx)
    archive = _zip({"index.py": _ASSET_INDEX_PY})
    key = "assets/fetch-instance-ids.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=archive)
    name = _layer_name(ctx)

    pub = lam.publish_layer_version(
        LayerName=name, Content={"S3Bucket": bucket, "S3Key": key},
        CompatibleRuntimes=["nodejs22.x"],
    )
    want_sha, want_size = _b64_sha256(archive), len(archive)
    assert pub["Content"]["CodeSha256"] == want_sha, (
        f"CodeSha256 must be base64(sha256) of the S3 object's bytes, {want_sha!r}; publish reported "
        f"{pub['Content']['CodeSha256']!r}"
    )
    assert pub["Content"]["CodeSize"] == want_size, (
        f"CodeSize must be the S3 object's byte length {want_size}; publish reported "
        f"{pub['Content']['CodeSize']!r}"
    )
    assert pub["Version"] == 1, f"the first publish of a new layer is version 1; got {pub['Version']!r}"
    assert pub["LayerVersionArn"] == f"{pub['LayerArn']}:1", (
        f"the version ARN must be the layer ARN plus ':1'; got {pub['LayerVersionArn']!r} for "
        f"layer {pub['LayerArn']!r}"
    )
    assert pub.get("CompatibleRuntimes") == ["nodejs22.x"], (
        f"CompatibleRuntimes must round-trip as declared; got {pub.get('CompatibleRuntimes')!r}"
    )

    got = lam.get_layer_version(LayerName=name, VersionNumber=1)
    pair = (got["Content"]["CodeSha256"], got["Content"]["CodeSize"])
    assert pair == (want_sha, want_size), (
        f"GetLayerVersion must report the same (CodeSha256, CodeSize) as the publish, "
        f"{(want_sha, want_size)!r}; it reported {pair!r}"
    )


def _zip(files):
    """A deterministic-enough deflated zip of {name: text}, built in-process (no asset bucket)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _b64_sha256(data):
    """Lambda's CodeSha256 spelling: base64 of the raw SHA-256 digest, not hex."""
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run one teardown step; return on the resource's own not-found codes, raise everything else."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code == a or code.endswith(a) for a in _ABSENT_CODES):
            return
        raise RuntimeError(f"{what}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _bucket(ctx, *, region=None, versioned=False):
    """Create a uniquely named bucket in *region* (default ctx.region), register its emptying delete."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-lyr-")
    # us-east-1 is the one region CreateBucket rejects a LocationConstraint for.
    kwargs = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return s3, name


def _drop_bucket(s3, name):
    """Delete every object version and delete marker, then the bucket."""
    def _do():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    _swallow(_do, f"bucket {name}")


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
                _swallow(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v), f"layer {name}:{lv['Version']}")

    ctx.on_cleanup(lambda: _swallow(_drop, f"layer {name}"))
    return name

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
