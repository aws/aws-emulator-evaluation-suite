"""s3-recording-config-writes-access-check-object-under-prefix."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-recording-config-writes-access-check-object-under-prefix"
GROUP = "s3-delivery"
SERVICES = ["groundstation", "iam", "s3"]

_PLACEHOLDER = "test-contact-id_YYYYMMDDThhmmssZ_test-data-Uuid.pcap"
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")
_RETRYABLE = (
    "Unable to create new S3 endpoint config - unable to get location of bucket. Ensure that "
    "Ground Station has s3:GetBucketLocation permissions on the bucket.",
    "Unable to create new S3 endpoint config - unable to write to the given bucket. Ensure that "
    "Ground Station has s3:PutObject permissions for the given bucket and prefix.",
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


def _empty_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket: str, prefix: str) -> list:
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found.extend((item["Key"], item["Size"]) for item in page.get("Contents", []))
    return found


def _record_config(ctx, gs, name: str, data: dict) -> str:
    """CreateConfig, retried only while the new role's grant has not yet reached Ground Station."""
    delay = 2.0
    for attempt in range(8):
        try:
            made = gs.create_config(name=name, configData=data, tags={"sim2real": CHECK})
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or err["Code"] != "InvalidParameterException":
                raise
            if err.get("Message") not in _RETRYABLE:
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
        assert isinstance(config_id, str) and _UUID.fullmatch(config_id), (
            f"CreateConfig returned a configId that is not a UUID ({type(config_id).__name__})"
        )
        arn_form = (
            rf"arn:[^:]+:groundstation:{re.escape(ctx.region)}:{ctx.account}"
            rf":config/s3-recording/{config_id}"
        )
        assert re.fullmatch(arn_form, made.get("configArn", "")), (
            "CreateConfig configArn is not the s3-recording config ARN of this account and Region "
            "ending in the returned configId"
        )
        return config_id
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An S3 recording config is accepted only after Ground Station writes an empty access-check
    object under the config's own prefix, stamped with the current epoch second.
    """
    gs = ctx.client("groundstation")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = "aws-groundstation-" + ctx.unique_name("sim2real-xsvc-gs-")
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))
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
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        "CreateRole returned an ARN that is not this account's role of the requested name"
    )
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetBucketLocation", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="recording", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="recording"), "NoSuchEntity"
        )
    )

    prefixes = ["downlink-a/", "downlink-b/nested/"]
    started = time.time()
    config_ids = []
    for prefix in prefixes:
        data = {
            "s3RecordingConfig": {
                "bucketArn": f"arn:aws:s3:::{bucket}",
                "roleArn": role_arn,
                "prefix": prefix,
            }
        }
        config_ids.append(_record_config(ctx, gs, ctx.unique_name("sim2real-xsvc-gs-cfg-"), data))
    finished = time.time()

    pattern = re.compile(r"\.groundstation_access_check_(\d+)$")
    for prefix, config_id in zip(prefixes, config_ids):
        read = gs.get_config(configId=config_id, configType="s3-recording")["configData"]
        assert read["s3RecordingConfig"]["prefix"] == prefix, (
            f"GetConfig returned prefix {read['s3RecordingConfig'].get('prefix')!r}, sent {prefix!r}"
        )
        written = _keys(s3, bucket, prefix)
        assert written, f"no object under {prefix!r} after the config was accepted"
        for key, size in written:
            assert key.startswith(prefix + _PLACEHOLDER + "."), (
                f"access-check key {key!r} does not start with {prefix + _PLACEHOLDER!r}"
            )
            stamp = pattern.search(key)
            assert stamp, f"access-check key {key!r} has no groundstation_access_check_<n> suffix"
            second = int(stamp.group(1))
            assert started - 5 <= second <= finished + 5, (
                f"access-check stamp {second} is not the epoch second of the create "
                f"({int(started)}..{int(finished)})"
            )
            assert size == 0, f"access-check object {key!r} holds {size} bytes, expected 0"

    everything = _keys(s3, bucket, "")
    stray = [key for key, _ in everything if not any(key.startswith(p) for p in prefixes)]
    assert stray == [], f"objects written outside the configured prefixes: {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
