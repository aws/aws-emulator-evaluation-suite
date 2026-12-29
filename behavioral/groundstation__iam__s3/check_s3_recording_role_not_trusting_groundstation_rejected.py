"""s3-recording-role-not-trusting-groundstation-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-recording-role-not-trusting-groundstation-rejected"
GROUP = "s3-delivery"
SERVICES = ["groundstation", "iam", "s3"]

# Ground Station reports a role it cannot assume as a failed bucket-location read.
_NOT_ASSUMED = (
    "Unable to create new S3 endpoint config - unable to get location of bucket. Ensure that "
    "Ground Station has s3:GetBucketLocation permissions on the bucket."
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


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _drain_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _under(s3, bucket: str, prefix: str) -> list:
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out.extend(item["Key"] for item in page.get("Contents", []))
    return out


def _settings(bucket: str, role_arn: str, prefix: str) -> dict:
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


def _own_config(ctx, gs, config_id: str) -> None:
    ctx.on_cleanup(
        _teardown(
            lambda c=config_id: gs.delete_config(configId=c, configType="s3-recording"),
            "ResourceNotFoundException",
        )
    )


def _create_when_assumable(ctx, gs, name: str, data: dict) -> str:
    """CreateConfig, retried while the role's trust has not yet reached Ground Station."""
    delay = 2.0
    for attempt in range(8):
        try:
            made = gs.create_config(name=name, configData=data, tags={"sim2real": CHECK})
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] == "InvalidParameterException" and err.get("Message") == _NOT_ASSUMED
            if attempt == 7 or not pending:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
            continue
        _own_config(ctx, gs, made["configId"])
        return _config_id_of(ctx, made)
    raise AssertionError("unreachable")


def _refused(ctx, gs, name: str, data: dict):
    """(code, message) of a CreateConfig expected to fail; an accepted config is deleted, then raises."""
    try:
        made = gs.create_config(name=name, configData=data, tags={"sim2real": CHECK})
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    _own_config(ctx, gs, made["configId"])
    raise AssertionError(f"CreateConfig was accepted with a role Ground Station may not assume: {made!r}")


def _config_names(gs) -> set:
    seen, token = set(), None
    while True:
        page = gs.list_configs(**({"nextToken": token} if token else {}))
        seen.update(entry["name"] for entry in page.get("configList", []))
        token = page.get("nextToken")
        if not token:
            return seen


def _recording_role(ctx, iam, service: str, bucket: str) -> tuple:
    name = ctx.unique_name("sim2real-xsvc-gs-rec-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust(service), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        "CreateRole returned an ARN that is not this account's role of the requested name"
    )
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetBucketLocation", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="recording", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="recording"), "NoSuchEntity")
    )
    return name, arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A recording role with full bucket access whose trust policy names another service principal
    is refused with InvalidParameterException; trusting groundstation.amazonaws.com admits it.
    """
    gs = ctx.client("groundstation")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = "aws-groundstation-" + ctx.unique_name("sim2real-xsvc-gs-")
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drain_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    other_name, other_arn = _recording_role(ctx, iam, "lambda.amazonaws.com", bucket)
    _, trusted_arn = _recording_role(ctx, iam, "groundstation.amazonaws.com", bucket)

    _create_when_assumable(
        ctx, gs, ctx.unique_name("sim2real-xsvc-gs-cfg-"), _settings(bucket, trusted_arn, "trusted/")
    )
    assert _under(s3, bucket, "trusted/"), "the trusted role's config left no access-check object"

    refused_name = ctx.unique_name("sim2real-xsvc-gs-cfg-")
    got = _refused(ctx, gs, refused_name, _settings(bucket, other_arn, "untrusted/"))
    assert got == ("InvalidParameterException", _NOT_ASSUMED), (
        f"a role trusting only lambda.amazonaws.com was answered {got!r}"
    )
    stray = _under(s3, bucket, "untrusted/")
    assert stray == [], f"objects were written through a role Ground Station may not assume: {stray!r}"
    assert refused_name not in _config_names(gs), f"refused config {refused_name!r} is listed"

    iam.update_assume_role_policy(RoleName=other_name, PolicyDocument=_trust("groundstation.amazonaws.com"))
    config_id = _create_when_assumable(ctx, gs, refused_name, _settings(bucket, other_arn, "untrusted/"))
    stored = gs.get_config(configId=config_id, configType="s3-recording")["configData"]
    assert stored["s3RecordingConfig"]["roleArn"] == other_arn, (
        f"the admitted config stores roleArn {stored['s3RecordingConfig'].get('roleArn')!r}"
    )
    assert _under(s3, bucket, "untrusted/"), (
        "no access-check object under 'untrusted/' once the role trusts groundstation.amazonaws.com"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
