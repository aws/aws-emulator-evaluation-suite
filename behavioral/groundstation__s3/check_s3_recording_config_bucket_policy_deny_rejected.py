"""s3-recording-config-bucket-policy-deny-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-recording-config-bucket-policy-deny-rejected"
GROUP = "s3-recording"
SERVICES = ["groundstation", "s3"]

_UNASSUMABLE = (
    "Unable to create new S3 endpoint config - unable to get location of bucket. "
    "Ensure that Ground Station has s3:GetBucketLocation permissions on the bucket."
)
_PUT_DENIED = (
    "Unable to create new S3 endpoint config - unable to write to the given bucket. "
    "Ensure that Ground Station has s3:PutObject permissions for the given bucket and prefix."
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _config_id(resp, config_type, ctx):
    """Check a CreateConfig/GetConfig answer names a UUID config id and the ARN built from it."""
    config_id = resp["configId"]
    assert isinstance(config_id, str) and _UUID.fullmatch(config_id), (
        f"configId is not a lowercase UUID ({type(config_id).__name__} of length {len(str(config_id))})"
    )
    assert resp["configType"] == config_type, f"configType was {resp['configType']!r}, expected {config_type!r}"
    want_arn = f"arn:aws:groundstation:{ctx.region}:{ctx.account}:config/{config_type}/{config_id}"
    assert resp["configArn"] == want_arn, "configArn does not name this Region, account, config type and id"
    return config_id


def _purge_and_delete(s3, bucket):
    """Empty the bucket of what Ground Station wrote, then delete it."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _create_retrying(gs, request, retry_message):
    """CreateConfig, retried while it is refused with ``retry_message`` (a change still landing)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return gs.create_config(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or err.get("Message") != retry_message:
                raise
            if attempt == 9:
                raise AssertionError(f"still refused after retries: {err.get('Message')!r}") from exc
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError("unreachable")


def _keys(s3, bucket, prefix):
    return [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", [])]


def _listed(gs, ctx, name):
    token = None
    while (ctx.time_left() or 300.0) > 30:
        page = gs.list_configs(**({"nextToken": token} if token else {}))
        if any(c["name"] == name for c in page.get("configList", [])):
            return True
        token = page.get("nextToken")
        if not token:
            return False
    raise AssertionError("ran out of time paging ListConfigs")


@tags(
    "axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """A bucket policy denying the role s3:PutObject under one prefix makes CreateConfig refuse an S3
    recording config there although the role's own policy allows it, while another prefix still
    records; once the bucket policy is deleted the refused request succeeds.

    Reference: https://docs.aws.amazon.com/ground-station/latest/ug/how-it-works.config.html
    """
    gs = ctx.client("groundstation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ("aws-groundstation-" + ctx.unique_name("sim2real-xsvc-gsdeny-")).lower()
    # us-east-1 is the one Region where S3 refuses a LocationConstraint.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _purge_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_name = ctx.unique_name("sim2real-xsvc-gsdeny-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "groundstation.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn.endswith(f":iam::{ctx.account}:role/{role_name}"), f"role ARN shape: {role_arn!r}"
    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetBucketLocation", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="record", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="record"), "NoSuchEntity"
    ))

    def request(name, prefix):
        return {
            "name": name,
            "configData": {"s3RecordingConfig": {
                "bucketArn": f"arn:aws:s3:::{bucket}", "roleArn": role_arn, "prefix": prefix,
            }},
            "tags": {"sim2real": CHECK},
        }

    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoWritesUnderQuarantine",
            "Effect": "Deny",
            "Principal": {"AWS": role_arn},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/quarantine/*",
        }],
    }
    # A new role is a principal S3 may not accept in a policy until it has propagated.
    delay = 2.0
    for attempt in range(10):
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicy" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_policy(Bucket=bucket), "NoSuchBucket"))
    in_force = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    assert [st["Effect"] for st in in_force] == ["Deny"], f"bucket policy reads back as {in_force!r}"

    control_name = ctx.unique_name("sim2real-xsvc-gsdeny-ok-")
    control = _create_retrying(gs, request(control_name, "open"), _UNASSUMABLE)
    ctx.on_cleanup(_teardown(
        lambda c=control["configId"]: gs.delete_config(configId=c, configType="s3-recording"),
        "ResourceNotFoundException",
    ))
    _config_id(control, "s3-recording", ctx)
    assert _keys(s3, bucket, "open/"), "the control config under open/ wrote no access-check object"

    denied_name = ctx.unique_name("sim2real-xsvc-gsdeny-q-")
    try:
        leaked = gs.create_config(**request(denied_name, "quarantine"))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        gs.delete_config(configId=leaked["configId"], configType=leaked["configType"])
        raise AssertionError(f"a prefix the bucket policy denies was accepted: {leaked!r}")
    assert got == ("InvalidParameterException", _PUT_DENIED), f"expected the PutObject refusal, got {got!r}"
    assert _keys(s3, bucket, "quarantine/") == [], "an object was written under the denied prefix"
    assert not _listed(gs, ctx, denied_name), f"refused config {denied_name!r} is listed by ListConfigs"

    s3.delete_bucket_policy(Bucket=bucket)
    accepted = _create_retrying(gs, request(denied_name, "quarantine"), _PUT_DENIED)
    ctx.on_cleanup(_teardown(
        lambda c=accepted["configId"]: gs.delete_config(configId=c, configType="s3-recording"),
        "ResourceNotFoundException",
    ))
    _config_id(accepted, "s3-recording", ctx)
    written = _keys(s3, bucket, "quarantine/")
    assert written and all(k.startswith("quarantine/test-contact-id_") for k in written), (
        f"expected the access-check object under quarantine/ once the policy was gone, found {written!r}"
    )
    assert _listed(gs, ctx, denied_name), f"accepted config {denied_name!r} is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
