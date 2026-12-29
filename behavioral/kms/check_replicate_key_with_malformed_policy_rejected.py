"""replicate-key-with-malformed-policy-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replicate-key-with-malformed-policy-rejected"
GROUP = "multi_region"
SERVICES = ["kms"]


def _schedule_deletion(kms, key_id: str):
    """Schedule the key for deletion in 7 days; tolerate only a key already gone or pending."""

    def undo() -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code == "KMSInvalidStateException":
                state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                if state in ("PendingDeletion", "PendingReplicaDeletion"):
                    return
            raise

    return undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(read, done, what: str, ctx):
    """Call ``read`` until ``done(value)``; raises on timeout."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 90))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ReplicateKey refuses a key policy that lacks a statement's Resource with
    MalformedPolicyDocumentException and creates no replica; the same call with the field restored
    creates the replica under that policy.
    """
    kms = ctx.client("kms")
    # A replica must live in a second Region of the same partition.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    remote = ctx.client("kms", region=replica_region)

    primary = kms.create_key(
        Description=ctx.unique_name("sim2real-mrk-policy-"),
        MultiRegion=True,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = primary["KeyId"]
    ctx.on_cleanup(_schedule_deletion(kms, key_id))
    assert re.fullmatch(r"mrk-[0-9a-f]{32}", key_id), f"a multi-Region key id has the mrk- form: {key_id!r}"
    partition = primary["Arn"].split(":")[1]
    replica_arn = f"arn:{partition}:kms:{replica_region}:{ctx.account}:key/{key_id}"
    # Registered before any ReplicateKey, so a replica an unexpected success makes is removed too.
    ctx.on_cleanup(_schedule_deletion(remote, replica_arn))

    sid = "RootAdministersReplica"
    statement = {
        "Sid": sid,
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "kms:*",
    }
    broken = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    got = _refusal(lambda: kms.replicate_key(
        KeyId=key_id, ReplicaRegion=replica_region, Policy=broken,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    ))
    assert got == ("MalformedPolicyDocumentException", "Missing required field Resource"), (
        f"ReplicateKey with a statement lacking Resource: {got!r}"
    )

    got = _refusal(lambda: remote.describe_key(KeyId=replica_arn))
    assert got == ("NotFoundException", f"Key '{replica_arn}' does not exist"), (
        f"the refused ReplicateKey left a replica behind: {got!r}"
    )
    config = kms.describe_key(KeyId=key_id)["KeyMetadata"]["MultiRegionConfiguration"]
    assert config["ReplicaKeys"] == [], f"the primary lists replicas after a refusal: {config!r}"

    valid = json.dumps({"Version": "2012-10-17", "Statement": [dict(statement, Resource="*")]})
    made = kms.replicate_key(
        KeyId=key_id, ReplicaRegion=replica_region, Policy=valid,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )
    assert made["ReplicaKeyMetadata"]["Arn"] == replica_arn, (
        f"replica ARN {made['ReplicaKeyMetadata']['Arn']!r}, expected {replica_arn!r}"
    )
    meta = _poll(
        lambda: remote.describe_key(KeyId=replica_arn)["KeyMetadata"],
        lambda m: m["KeyState"] == "Enabled",
        "the replica reaching Enabled", ctx,
    )
    assert meta["MultiRegionConfiguration"]["MultiRegionKeyType"] == "REPLICA", f"replica metadata {meta!r}"
    stored = json.loads(remote.get_key_policy(KeyId=replica_arn, PolicyName="default")["Policy"])
    sids = [s.get("Sid") for s in stored["Statement"]]
    assert sids == [sid], f"the replica's key policy holds statements {sids!r}, expected [{sid!r}]"
    assert stored["Statement"][0]["Resource"] == "*", f"replica policy statement {stored['Statement'][0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
