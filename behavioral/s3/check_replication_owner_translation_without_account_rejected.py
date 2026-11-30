"""replication-owner-translation-without-account-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-owner-translation-without-account-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_MISSING_ACCOUNT_MESSAGE = "Account must be specified if the Owner in AccessControlTranslation has a value"

# What S3 answers while a just-created role cannot yet be used for replication.
_ROLE_PENDING_CODES = ("AccessDenied", "MalformedPolicy")


def _expect_refused(call) -> tuple:
    """``(code, message)`` from the ClientError ``call`` raises; raising when the call succeeds."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected S3 to refuse the configuration, it answered {reply!r}")


def _gone_ok(undo, *absent: str):
    """Cleanup wrapper: ``undo`` must succeed unless S3 or IAM says the thing is already absent."""

    def _call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _call


def _purge(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        items = page.get("Versions", []) + page.get("DeleteMarkers", [])
        if items:
            s3.delete_objects(Bucket=bucket, Delete={
                "Objects": [{"Key": i["Key"], "VersionId": i["VersionId"]} for i in items]})
    s3.delete_bucket(Bucket=bucket)


def _make_versioned(ctx, s3, bucket: str) -> None:
    settings = {"Tags": [{"Key": "sim2real", "Value": CHECK}]}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        settings["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration=settings)
    ctx.on_cleanup(_gone_ok(lambda b=bucket: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})


def _role_for(ctx, iam, origin: str, replica: str) -> str:
    """An S3-assumable role whose inline policy covers replication from origin to replica only."""
    name = ctx.unique_name("sim2real-act-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{origin}"},
        {"Effect": "Allow", "Action": ["s3:GetObjectVersionForReplication",
                                       "s3:GetObjectVersionAcl"],
         "Resource": f"arn:aws:s3:::{origin}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ObjectOwnerOverrideToBucketOwner"],
         "Resource": f"arn:aws:s3:::{replica}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="crr-owner", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone_ok(
        lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="crr-owner"), "NoSuchEntity"))
    return role_arn


def _config(role_arn: str, replica: str, account: str | None) -> dict:
    destination = {"Bucket": f"arn:aws:s3:::{replica}",
                   "AccessControlTranslation": {"Owner": "Destination"}}
    if account is not None:
        destination["Account"] = account
    return {"Role": role_arn, "Rules": [{
        "ID": "owner-override", "Priority": 7, "Status": "Enabled",
        "Filter": {"Prefix": "reports/"},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": destination,
    }]}


def _store_once_role_usable(ctx, write) -> None:
    """Run ``write`` until S3 accepts the fresh role, retrying only its pending-role answers."""
    stop = time.monotonic() + max(15.0, min(90.0, ctx.time_left() - 60.0))
    wait = 1.0
    for tries in range(1, 9):
        try:
            write()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _ROLE_PENDING_CODES:
                raise
            if tries == 8 or time.monotonic() + wait > stop:
                raise AssertionError(
                    f"after {tries} tries S3 still refused the new role with {code!r}") from exc
        time.sleep(wait)
        wait = min(wait * 2, 16.0)


def _read_destination(s3, bucket: str, ctx) -> dict:
    """The single stored rule's Destination, polled until it carries an owner translation."""
    stop = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 30.0))
    seen = None
    while True:
        try:
            rules = s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
            seen = rules
            if len(rules) == 1 and "AccessControlTranslation" in rules[0]["Destination"]:
                return rules[0]["Destination"]
        except ClientError as exc:
            seen = exc.response["Error"]["Code"]
        if time.monotonic() > stop:
            raise AssertionError(f"no stored rule with an owner translation; last read {seen!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication rule that translates replica ownership must name the destination Account:
    without it the rule is refused, with the owner's account it is stored and reads back.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    origin = ctx.unique_name("sim2real-act-src-")
    replica = ctx.unique_name("sim2real-act-dst-")
    # Created ahead of the buckets so its teardown follows theirs.
    role_arn = _role_for(ctx, iam, origin, replica)
    _make_versioned(ctx, s3, origin)
    _make_versioned(ctx, s3, replica)

    _store_once_role_usable(ctx, lambda: s3.put_bucket_replication(
        Bucket=origin, ReplicationConfiguration=_config(role_arn, replica, ctx.account)))
    kept = _read_destination(s3, origin, ctx)
    assert kept.get("Account") == ctx.account and kept["AccessControlTranslation"] == {
        "Owner": "Destination"}, f"stored destination lacks the account or translation: {kept!r}"

    got = _expect_refused(lambda: s3.put_bucket_replication(
        Bucket=origin, ReplicationConfiguration=_config(role_arn, replica, None)))
    want = ("InvalidRequest", _MISSING_ACCOUNT_MESSAGE)
    assert got == want, f"owner translation without Account: expected {want!r}, got {got!r}"

    still = _read_destination(s3, origin, ctx)
    assert still == kept, f"the refused write replaced the stored destination with {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
