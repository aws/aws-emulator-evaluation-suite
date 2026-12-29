"""s3-recording-update-to-prefix-outside-role-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-recording-update-to-prefix-outside-role-grant-rejected"
GROUP = "s3-delivery"
SERVICES = ["groundstation", "iam", "s3"]

_CANNOT_LOCATE = (
    "Unable to create new S3 endpoint config - unable to get location of bucket. Ensure that "
    "Ground Station has s3:GetBucketLocation permissions on the bucket."
)
_CANNOT_WRITE = (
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


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys_at(s3, bucket: str, prefix: str) -> list:
    acc = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        acc.extend(item["Key"] for item in page.get("Contents", []))
    return acc


def _data(bucket: str, role_arn: str, prefix: str) -> dict:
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


def _first_create(ctx, gs, name: str, data: dict) -> str:
    """CreateConfig, retried on the grant refusals while the new role reaches Ground Station."""
    delay = 2.0
    for attempt in range(8):
        try:
            made = gs.create_config(name=name, configData=data, tags={"sim2real": CHECK})
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] == "InvalidParameterException" and err.get("Message") in (
                _CANNOT_LOCATE,
                _CANNOT_WRITE,
            )
            if attempt == 7 or not pending:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
            continue
        config_id = made["configId"]
        ctx.on_cleanup(
            _teardown(
                lambda c=config_id: gs.delete_config(configId=c, configType="s3-recording"),
                "ResourceNotFoundException",
            )
        )
        return _config_id_of(ctx, made)
    raise AssertionError("unreachable")


def _update_refusal(fn):
    """(code, message) of an UpdateConfig expected to fail; a success raises with the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"UpdateConfig was accepted for a prefix the role may not write: {answer!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateConfig moving a recording config to a prefix the role's s3:PutObject grant excludes is
    refused with InvalidParameterException and leaves the stored prefix; a granted prefix is taken.
    """
    gs = ctx.client("groundstation")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = "aws-groundstation-" + ctx.unique_name("sim2real-xsvc-gs-")
    create_args = {}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **create_args)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_name = ctx.unique_name("sim2real-xsvc-gs-rec-")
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
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        "CreateRole returned an ARN that is not this account's role of the requested name"
    )
    scoped = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetBucketLocation", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/granted/*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="recording", PolicyDocument=json.dumps(scoped))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="recording"), "NoSuchEntity")
    )

    name = ctx.unique_name("sim2real-xsvc-gs-cfg-")
    first, outside, second = "granted/first/", "ungranted/", "granted/second/"
    config_id = _first_create(ctx, gs, name, _data(bucket, role_arn, first))
    assert _keys_at(s3, bucket, first), f"the created config left no object under {first!r}"

    got = _update_refusal(
        lambda: gs.update_config(
            configId=config_id,
            configType="s3-recording",
            name=name,
            configData=_data(bucket, role_arn, outside),
        )
    )
    assert got == ("InvalidParameterException", _CANNOT_WRITE), (
        f"an update to a prefix outside the role's grant was answered {got!r}"
    )
    kept = gs.get_config(configId=config_id, configType="s3-recording")["configData"]
    assert kept["s3RecordingConfig"]["prefix"] == first, (
        f"the refused update changed the stored prefix to {kept['s3RecordingConfig'].get('prefix')!r}"
    )
    written = _keys_at(s3, bucket, outside)
    assert written == [], f"objects appeared under the ungranted prefix: {written!r}"

    updated = gs.update_config(
        configId=config_id,
        configType="s3-recording",
        name=name,
        configData=_data(bucket, role_arn, second),
    )
    assert updated["configId"] == config_id, (
        f"UpdateConfig answered configId {updated.get('configId')!r} for the config it updated"
    )
    moved = gs.get_config(configId=config_id, configType="s3-recording")["configData"]
    assert moved["s3RecordingConfig"]["prefix"] == second, (
        f"after a granted update the stored prefix is {moved['s3RecordingConfig'].get('prefix')!r}"
    )
    assert _keys_at(s3, bucket, second), f"the granted update left no object under {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
