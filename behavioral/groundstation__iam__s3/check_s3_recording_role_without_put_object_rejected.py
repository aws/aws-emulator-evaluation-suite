"""s3-recording-role-without-put-object-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-recording-role-without-put-object-rejected"
GROUP = "s3-delivery"
SERVICES = ["groundstation", "iam", "s3"]

_NO_LOCATION = (
    "Unable to create new S3 endpoint config - unable to get location of bucket. Ensure that "
    "Ground Station has s3:GetBucketLocation permissions on the bucket."
)
_NO_WRITE = (
    "Unable to create new S3 endpoint config - unable to write to the given bucket. Ensure that "
    "Ground Station has s3:PutObject permissions for the given bucket and prefix."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _objects_under(s3, bucket: str, prefix: str) -> list:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(item["Key"] for item in page.get("Contents", []))
    return keys


def _recording(bucket: str, role_arn: str, prefix: str) -> dict:
    return {
        "s3RecordingConfig": {
            "bucketArn": f"arn:aws:s3:::{bucket}",
            "roleArn": role_arn,
            "prefix": prefix,
        }
    }



def _config_id_of(ctx, made: dict) -> str:
    """The configId CreateConfig returned, after checking it is a UUID named by this account's ARN."""
    config_id = made.get("configId")
    assert isinstance(config_id, str) and re.fullmatch(
        r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", config_id
    ), f"CreateConfig returned a configId that is not a UUID ({type(config_id).__name__})"
    arn_form = (
        rf"arn:[^:]+:groundstation:{re.escape(ctx.region)}:{ctx.account}"
        rf":config/s3-recording/{config_id}"
    )
    assert re.fullmatch(arn_form, made.get("configArn", "")), (
        "CreateConfig configArn is not this account's s3-recording config ARN for the returned configId"
    )
    return config_id


def _forget_config(ctx, gs, config_id: str) -> None:
    ctx.on_cleanup(
        _teardown(
            lambda c=config_id: gs.delete_config(configId=c, configType="s3-recording"),
            "ResourceNotFoundException",
        )
    )


def _create_once_grant_lands(ctx, gs, name: str, data: dict) -> str:
    """CreateConfig, retried on the grant refusals while a role edit has not reached Ground Station."""
    delay = 2.0
    for attempt in range(8):
        try:
            made = gs.create_config(name=name, configData=data, tags={"sim2real": CHECK})
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] == "InvalidParameterException" and err.get("Message") in (
                _NO_LOCATION,
                _NO_WRITE,
            )
            if attempt == 7 or not waiting:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
            continue
        _forget_config(ctx, gs, made["configId"])
        return _config_id_of(ctx, made)
    raise AssertionError("unreachable")


def _refusal(ctx, gs, name: str, data: dict):
    """(code, message) of a CreateConfig expected to fail; an accepted config is deleted, then raises.

    A location refusal means the new role is not yet assumable, so that one answer is retried.
    """
    delay = 2.0
    for attempt in range(6):
        try:
            made = gs.create_config(name=name, configData=data, tags={"sim2real": CHECK})
        except ClientError as exc:
            got = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            if got == ("InvalidParameterException", _NO_LOCATION) and attempt < 5:
                time.sleep(delay)
                delay = min(delay * 2, 10.0)
                continue
            return got
        _forget_config(ctx, gs, made["configId"])
        raise AssertionError(f"CreateConfig was accepted for a role without s3:PutObject: {made!r}")
    raise AssertionError("unreachable")


def _listed_names(gs) -> set:
    names, token = set(), None
    while True:
        page = gs.list_configs(**({"nextToken": token} if token else {}))
        names.update(entry["name"] for entry in page.get("configList", []))
        token = page.get("nextToken")
        if not token:
            return names


def _role(ctx, iam, statements: list) -> tuple:
    name = ctx.unique_name("sim2real-xsvc-gs-rec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "groundstation.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        "CreateRole returned an ARN that is not this account's role of the requested name"
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="recording",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="recording"), "NoSuchEntity")
    )
    return name, arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role that may read the bucket's location but lacks s3:PutObject is refused as a recording
    role with InvalidParameterException; granting s3:PutObject on the same role lets the config in.
    """
    gs = ctx.client("groundstation")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = "aws-groundstation-" + ctx.unique_name("sim2real-xsvc-gs-")
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    locate = {"Effect": "Allow", "Action": "s3:GetBucketLocation", "Resource": f"arn:aws:s3:::{bucket}"}
    write = {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"}
    partial_name, partial_arn = _role(ctx, iam, [locate])
    _, full_arn = _role(ctx, iam, [locate, write])

    control_prefix, refused_prefix = "control/", "partial/"
    _create_once_grant_lands(
        ctx, gs, ctx.unique_name("sim2real-xsvc-gs-cfg-"), _recording(bucket, full_arn, control_prefix)
    )
    assert _objects_under(s3, bucket, control_prefix), (
        f"the accepted control config left no access-check object under {control_prefix!r}"
    )

    refused_name = ctx.unique_name("sim2real-xsvc-gs-cfg-")
    got = _refusal(ctx, gs, refused_name, _recording(bucket, partial_arn, refused_prefix))
    assert got == ("InvalidParameterException", _NO_WRITE), (
        f"a role without s3:PutObject was answered {got!r}"
    )
    landed = _objects_under(s3, bucket, refused_prefix)
    assert landed == [], f"objects appeared under {refused_prefix!r} for the refused role: {landed!r}"
    assert refused_name not in _listed_names(gs), (
        f"refused config {refused_name!r} is listed by ListConfigs"
    )

    iam.put_role_policy(
        RoleName=partial_name,
        PolicyName="recording",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [locate, write]}),
    )
    config_id = _create_once_grant_lands(
        ctx, gs, refused_name, _recording(bucket, partial_arn, refused_prefix)
    )
    stored = gs.get_config(configId=config_id, configType="s3-recording")["configData"]
    assert stored["s3RecordingConfig"]["roleArn"] == partial_arn, (
        f"the accepted config stores roleArn {stored['s3RecordingConfig'].get('roleArn')!r}"
    )
    assert _objects_under(s3, bucket, refused_prefix), (
        f"no access-check object under {refused_prefix!r} once the role was granted s3:PutObject"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
