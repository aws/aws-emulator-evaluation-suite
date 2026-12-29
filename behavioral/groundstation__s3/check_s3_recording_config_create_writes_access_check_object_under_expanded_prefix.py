"""s3-recording-config-create-writes-access-check-object-under-expanded-prefix."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-recording-config-create-writes-access-check-object-under-expanded-prefix"
GROUP = "s3-recording"
SERVICES = ["groundstation", "s3"]

_NOT_READY = (
    "Unable to create new S3 endpoint config - unable to get location of bucket. "
    "Ensure that Ground Station has s3:GetBucketLocation permissions on the bucket.",
    "Unable to create new S3 endpoint config - unable to write to the given bucket. "
    "Ensure that Ground Station has s3:PutObject permissions for the given bucket and prefix.",
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SAMPLE_FILE = "test-contact-id_YYYYMMDDThhmmssZ_test-data-Uuid.pcap.groundstation_access_check_"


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


def _drop_bucket(s3, bucket):
    """Remove every object Ground Station wrote, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _create_when_role_usable(gs, request):
    """CreateConfig, retried while the new role is still unusable to Ground Station."""
    delay = 2.0
    for attempt in range(10):
        try:
            return gs.create_config(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or err.get("Message") not in _NOT_READY:
                raise
            if attempt == 9:
                raise AssertionError(f"role never became usable: {err.get('Message')!r}") from exc
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError("unreachable")


@tags(
    "axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
    "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """Creating an S3 recording config makes Ground Station write an empty access-check object into
    the bucket through the role, under the prefix with its date keys expanded to today's UTC date.

    Reference: https://docs.aws.amazon.com/ground-station/latest/ug/how-it-works.config.html
    """
    gs = ctx.client("groundstation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ("aws-groundstation-" + ctx.unique_name("sim2real-xsvc-gsrec-")).lower()
    # us-east-1 is the one Region where S3 refuses a LocationConstraint.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_name = ctx.unique_name("sim2real-xsvc-gsrec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "groundstation.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"role ARN has an unexpected shape: {role_arn!r}"
    )
    writer = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetBucketLocation", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="recording-writer", PolicyDocument=json.dumps(writer))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="recording-writer"), "NoSuchEntity"
    ))

    prefix = "passes/{config-name}/{year}/{month}/{day}/{satellite_id}"
    name = ctx.unique_name("sim2real-xsvc-gsrec-")
    before = datetime.datetime.now(datetime.timezone.utc)
    created = _create_when_role_usable(gs, {
        "name": name,
        "configData": {"s3RecordingConfig": {
            "bucketArn": f"arn:aws:s3:::{bucket}", "roleArn": role_arn, "prefix": prefix,
        }},
        "tags": {"sim2real": CHECK},
    })
    ctx.on_cleanup(_teardown(
        lambda c=created["configId"]: gs.delete_config(configId=c, configType="s3-recording"),
        "ResourceNotFoundException",
    ))
    after = datetime.datetime.now(datetime.timezone.utc)
    config_id = _config_id(created, "s3-recording", ctx)

    # The documented expansion zero-pads month and day; the access check runs before the config has a
    # contact, satellite or stored name, so those keys expand to sample values.
    expansions = {
        f"passes/test-config-name/{d:%Y}/{d:%m}/{d:%d}/test-satellite-id/" for d in (before, after)
    }
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    keys = []
    while not keys:
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
        if not keys:
            assert time.monotonic() < deadline, "no access-check object appeared in the bucket"
            time.sleep(2)
    for key in keys:
        head, _, stamp = key.rpartition(_SAMPLE_FILE)
        assert head in expansions and stamp.isdigit(), (
            f"object key {key!r} is not one of {sorted(expansions)!r} + {_SAMPLE_FILE!r} + epoch seconds"
        )
        written = int(stamp)
        # Ten seconds either side allow for clock skew between this host and AWS.
        assert int(before.timestamp()) - 10 <= written <= int(after.timestamp()) + 10, (
            f"access-check suffix {written} is outside the create call ({before.timestamp():.0f}..{after.timestamp():.0f})"
        )
        size = s3.head_object(Bucket=bucket, Key=key)["ContentLength"]
        assert size == 0, f"access-check object {key!r} holds {size} bytes, expected 0"

    stored = gs.get_config(configId=config_id, configType="s3-recording")
    assert _config_id(stored, "s3-recording", ctx) == config_id, "GetConfig names another config id"
    assert stored["name"] == name, f"stored name {stored['name']!r} != {name!r}"
    assert stored["configData"]["s3RecordingConfig"] == {
        "bucketArn": f"arn:aws:s3:::{bucket}", "roleArn": role_arn, "prefix": prefix,
    }, f"stored S3 recording data differs: {stored['configData']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
