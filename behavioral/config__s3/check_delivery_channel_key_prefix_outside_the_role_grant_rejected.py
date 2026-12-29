"""delivery-channel-key-prefix-outside-the-role-grant-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_RECORDER_FIELDS = ("name", "roleARN", "recordingGroup", "recordingMode")


def _call(fn, attempts=6):
    """Run fn, backing off on Config's low request-rate throttle only."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _wait(probe, done, timeout_s, what):
    """Read until done(value) holds; raise naming the last value when timeout_s runs out."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached within {timeout_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_bucket(s3, bucket):
    """Delete every object version and the bucket; Config can still be writing for a moment."""
    for attempt in range(5):
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 4:
                raise
            time.sleep(3.0 * (attempt + 1))


def _new_bucket(ctx, s3):
    name = ctx.unique_name()
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _purge_bucket(s3, b))
    return name


def _recorder_role(ctx, iam, statements):
    """A role Config assumes, carrying only the inline statements given."""
    name = ctx.unique_name()
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "config.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust)
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="config-delivery",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="config-delivery"),
        "NoSuchEntity",
    ))
    return arn


def _hold_singletons(ctx, cfg):
    """Config allows one customer recorder and one delivery channel per Region: note what is
    there, clear it so this check can make its own, and put it back after the check."""
    recorders = [
        r for r in _call(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    running = {
        s["name"] for s in _call(cfg.describe_configuration_recorder_status)[
            "ConfigurationRecordersStatus"] if s.get("recording")
    }
    channels = _call(cfg.describe_delivery_channels)["DeliveryChannels"]

    def restore():
        for r in recorders:
            body = {k: v for k, v in r.items() if k in _RECORDER_FIELDS}
            _call(lambda b=body: cfg.put_configuration_recorder(ConfigurationRecorder=b))
        for c in channels:
            _call(lambda c=c: cfg.put_delivery_channel(DeliveryChannel=c))
        for r in recorders:
            if r["name"] in running:
                _call(lambda n=r["name"]: cfg.start_configuration_recorder(
                    ConfigurationRecorderName=n))

    ctx.on_cleanup(restore)
    for r in recorders:
        _call(lambda n=r["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for c in channels:
        _call(lambda n=c["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for r in recorders:
        _call(lambda n=r["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))


def _put_recorder(ctx, cfg, role_arn, types):
    name = ctx.unique_name()
    body = {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {
            "allSupported": False,
            "includeGlobalResourceTypes": False,
            "recordingStrategy": {"useOnly": "INCLUSION_BY_RESOURCE_TYPES"},
            "resourceTypes": list(types),
        },
    }
    ctx.on_cleanup(_teardown(
        lambda: _call(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name)),
        "NoSuchConfigurationRecorderException",
    ))
    # Config refuses a role it cannot assume yet; a new role takes a few seconds to reach it.
    for attempt in range(8):
        try:
            _call(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            return name
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientPermissionsException" or attempt == 7:
                raise
            time.sleep(3.0 * (attempt + 1))
    raise AssertionError("unreachable")


def _put_channel(cfg, channel, attempts=8):
    """PutDeliveryChannel, waiting out a new role's grant reaching Config (bounded)."""
    for attempt in range(attempts):
        try:
            return _call(lambda: cfg.put_delivery_channel(DeliveryChannel=channel))
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InsufficientDeliveryPolicyException" or attempt == attempts - 1:
                raise
            time.sleep(3.0 * (attempt + 1))
    raise AssertionError("unreachable")


def _keys(s3, bucket, prefix=""):
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out.extend(o["Key"] for o in page.get("Contents", []))
    return out


CHECK = "delivery-channel-key-prefix-outside-the-role-grant-rejected"
GROUP = "delivery-channel"
SERVICES = ["config", "s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data", "resource:account-singleton:config-delivery-channel",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """PutDeliveryChannel proves Config can write under the channel's key prefix: a prefix the
    recorder role may write is accepted and probed in S3, one outside the grant is refused.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/s3-bucket-policy.html
    """
    cfg = ctx.client("config")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    _hold_singletons(ctx, cfg)

    bucket = _new_bucket(ctx, s3)
    role_arn = _recorder_role(ctx, iam, [
        {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/granted/AWSLogs/{ctx.account}/*"},
    ])
    _put_recorder(ctx, cfg, role_arn, ["AWS::S3::Bucket"])
    channel = ctx.unique_name()
    granted = {"name": channel, "s3BucketName": bucket, "s3KeyPrefix": "granted"}
    _put_channel(cfg, granted)
    ctx.on_cleanup(_teardown(
        lambda: _call(lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel)),
        "NoSuchDeliveryChannelException",
    ))
    _wait(lambda: _keys(s3, bucket, "granted/"), bool, _cap(ctx, 120),
          "Config's writability probe under the granted prefix")

    outside = dict(granted, s3KeyPrefix="ungranted")
    got = _refusal(lambda: _call(lambda: cfg.put_delivery_channel(DeliveryChannel=outside)))
    assert got == (
        "InsufficientDeliveryPolicyException",
        f"Insufficient delivery policy to s3 bucket: {bucket}, unable to write to bucket, "
        "provided s3 key prefix is 'ungranted', provided kms key is 'null'.",
    ), f"a key prefix outside the role's grant was answered {got!r}"

    listed = _call(lambda: cfg.describe_delivery_channels(
        DeliveryChannelNames=[channel]))["DeliveryChannels"]
    assert [c.get("s3KeyPrefix") for c in listed] == ["granted"], (
        f"the refused update changed the channel: {listed!r}")
    written = _keys(s3, bucket, "ungranted/")
    assert written == [], f"objects were written under the refused prefix: {written!r}"

    _put_channel(cfg, granted, attempts=1)
    again = _call(lambda: cfg.describe_delivery_channels(
        DeliveryChannelNames=[channel]))["DeliveryChannels"]
    assert [(c.get("s3BucketName"), c.get("s3KeyPrefix")) for c in again] == [
        (bucket, "granted")], f"the granted prefix was not accepted again: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
