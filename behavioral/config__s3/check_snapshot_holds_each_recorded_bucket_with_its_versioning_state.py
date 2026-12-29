"""snapshot-holds-each-recorded-bucket-with-its-versioning-state."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_SNAPSHOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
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


def _start_recorder(ctx, cfg, name):
    ctx.on_cleanup(_teardown(
        lambda: _call(lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=name)),
        "NoSuchConfigurationRecorderException",
    ))
    _call(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=name))


def _keys(s3, bucket, prefix=""):
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out.extend(o["Key"] for o in page.get("Contents", []))
    return out


def _snapshot_doc(s3, bucket, key):
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body[:2] == b"\x1f\x8b", f"snapshot object {key!r} is not gzip: {body[:8]!r}"
    return json.loads(gzip.decompress(body))


def _recorded(cfg, resource_type, resource_id):
    """Configuration items Config holds for one resource; none yet reads as []."""
    try:
        return _call(lambda: cfg.get_resource_config_history(
            resourceType=resource_type, resourceId=resource_id, limit=10,
        ))["configurationItems"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotDiscoveredException":
            return []
        raise


def _deliver(cfg, channel):
    """DeliverConfigSnapshot; Config admits about one delivery per account every few minutes,
    so a throttled request is retried with a bounded backoff."""
    for attempt in range(10):
        try:
            return cfg.deliver_config_snapshot(deliveryChannelName=channel)["configSnapshotId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 9:
                raise
            time.sleep(min(10.0 * 2 ** attempt, 60.0))
    raise AssertionError("unreachable")


CHECK = "snapshot-holds-each-recorded-bucket-with-its-versioning-state"
GROUP = "snapshot-delivery"
SERVICES = ["config", "s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "resource:account-singleton:config-delivery-channel",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """DeliverConfigSnapshot writes one gzipped object to the channel's bucket, keyed by its id,
    holding an item for every recorded bucket with that bucket's versioning state.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/deliver-snapshot-cli.html
    """
    cfg = ctx.client("config")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    _hold_singletons(ctx, cfg)

    target = _new_bucket(ctx, s3)
    versioned = _new_bucket(ctx, s3)
    plain = _new_bucket(ctx, s3)
    s3.put_bucket_versioning(Bucket=versioned, VersioningConfiguration={"Status": "Enabled"})

    role_arn = _recorder_role(ctx, iam, [
        {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{target}/AWSLogs/{ctx.account}/*"},
    ])
    recorder = _put_recorder(ctx, cfg, role_arn, ["AWS::S3::Bucket"])
    channel = ctx.unique_name()
    _put_channel(cfg, {"name": channel, "s3BucketName": target})
    ctx.on_cleanup(_teardown(
        lambda: _call(lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel)),
        "NoSuchDeliveryChannelException",
    ))
    _start_recorder(ctx, cfg, recorder)
    # A change made while the recorder runs gives Config a configuration item to record.
    for bucket in (versioned, plain):
        s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
            {"Key": "purpose", "Value": "recorded-bucket"}]})

    for bucket in (versioned, plain):
        _wait(lambda b=bucket: _recorded(cfg, "AWS::S3::Bucket", b), bool,
              _cap(ctx, 420), f"a configuration item for bucket {bucket!r}")

    snapshot_id = _deliver(cfg, channel)
    assert isinstance(snapshot_id, str) and _SNAPSHOT_ID.fullmatch(snapshot_id), (
        f"DeliverConfigSnapshot returned {snapshot_id!r}, not a lowercase UUID")
    keys = _wait(lambda: _keys(s3, target), lambda ks: any(snapshot_id in k for k in ks),
                 _cap(ctx, 600), f"an object for snapshot {snapshot_id!r} in {target!r}")
    snap_keys = [k for k in keys if snapshot_id in k]
    assert len(snap_keys) == 1, f"expected one object for the snapshot, found {snap_keys!r}"
    key = snap_keys[0]
    head, _, filename = key.rpartition("/")
    assert head.startswith(f"AWSLogs/{ctx.account}/Config/{ctx.region}/"), (
        f"snapshot key {key!r} is not under the account's Config prefix for {ctx.region!r}")
    assert head.endswith("/ConfigSnapshot"), f"snapshot key {key!r} is not in a ConfigSnapshot folder"
    assert filename.startswith(f"{ctx.account}_Config_{ctx.region}_ConfigSnapshot_"), (
        f"snapshot file name {filename!r} does not name the account, Region and kind")
    assert filename.endswith(f"_{snapshot_id}.json.gz"), (
        f"snapshot file name {filename!r} does not end with the returned id")

    doc = _snapshot_doc(s3, target, key)
    assert doc.get("configSnapshotId") == snapshot_id, (
        f"the object names snapshot {doc.get('configSnapshotId')!r}, not {snapshot_id!r}")
    items = doc["configurationItems"]
    by_id = {
        i.get("resourceId"): i for i in items if i.get("resourceType") == "AWS::S3::Bucket"
    }
    for bucket in (versioned, plain, target):
        assert bucket in by_id, (
            f"recorded bucket {bucket!r} is missing from a snapshot of {len(items)} items")
    states = {
        b: by_id[b].get("supplementaryConfiguration", {})
        .get("BucketVersioningConfiguration", {}).get("status")
        for b in (versioned, plain)
    }
    assert states == {versioned: "Enabled", plain: "Off"}, (
        f"snapshot versioning states {states!r} do not match the buckets' settings")
    assert by_id[versioned].get("awsRegion") == ctx.region, (
        f"snapshot item region {by_id[versioned].get('awsRegion')!r}, expected {ctx.region!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
