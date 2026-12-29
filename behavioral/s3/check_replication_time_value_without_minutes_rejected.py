"""replication-time-value-without-minutes-rejected."""
from __future__ import annotations

import base64
import json
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-time-value-without-minutes-rejected"
GROUP = "replication-time-control"
SERVICES = ["s3"]

_RTC_MINUTES = 15
_SENT_TIME = f"<Time><Minutes>{_RTC_MINUTES}</Minutes></Time>".encode()
_EMPTY_TIME = b"<Time><Minutes></Minutes></Time>"
_REFUSAL = ("InvalidArgument", "Invalid time minute value")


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _versioned_bucket(ctx, s3, name: str) -> None:
    """Create ``name`` with versioning on (replication needs it on both ends) and its teardown."""
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=name: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _role(ctx, iam, name: str, source: str, target: str) -> str:
    """A role S3 may assume that holds only the replication permissions for these two buckets."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow", "Action": ["s3:GetObjectVersionForReplication",
                                       "s3:GetObjectVersionAcl", "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateDelete",
                                       "s3:ReplicateTags"],
         "Resource": f"arn:aws:s3:::{target}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"), "NoSuchEntity"))
    return arn


def _rtc_config(role_arn: str, target: str) -> dict:
    """One enabled rule replicating everything with RTC on and its required metrics."""
    return {"Role": role_arn, "Rules": [{
        "ID": "rtc", "Priority": 1, "Status": "Enabled", "Filter": {},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {
            "Bucket": f"arn:aws:s3:::{target}",
            "Metrics": {"Status": "Enabled", "EventThreshold": {"Minutes": _RTC_MINUTES}},
            "ReplicationTime": {"Status": "Enabled", "Time": {"Minutes": _RTC_MINUTES}},
        },
    }]}


def _put_with_empty_minutes(s3, bucket: str, config: dict):
    """PutBucketReplication of ``config`` with its Time Minutes element sent empty.

    The SDK only serialises integers, so the element is emptied before signing and the
    body's CRC32 checksum header is recomputed to match; the hook lives for this call only.
    """

    def empty_minutes(request, **_):
        body = request.data if isinstance(request.data, bytes) else request.data.encode()
        assert body.count(_SENT_TIME) == 1, f"the serialised body has no single {_SENT_TIME!r}"
        body = body.replace(_SENT_TIME, _EMPTY_TIME)
        for header in [h for h in request.headers if h.lower().startswith("x-amz-checksum-")]:
            del request.headers[header]
        request.headers["x-amz-checksum-crc32"] = base64.b64encode(
            zlib.crc32(body).to_bytes(4, "big")).decode()
        request.headers["Content-Length"] = str(len(body))
        request.data = body

    event = "before-sign.s3.PutBucketReplication"
    s3.meta.events.register(event, empty_minutes)
    try:
        return s3.put_bucket_replication(Bucket=bucket, ReplicationConfiguration=config)
    finally:
        s3.meta.events.unregister(event, empty_minutes)


def _stored_rules(ctx, s3, bucket: str) -> list:
    """The bucket's replication rules, read until an accepted configuration is visible."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        try:
            return s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ReplicationConfigurationNotFoundError":
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the accepted replication configuration never read back")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutBucketReplication refuses an S3 RTC Time whose Minutes element holds no value, storing
    nothing on a fresh bucket and leaving a stored rule unchanged; Minutes 15 is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-rtv-src-").lower()
    target = ctx.unique_name("sim2real-rtv-dst-").lower()
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-rtv-"), source, target)
    _versioned_bucket(ctx, s3, target)
    _versioned_bucket(ctx, s3, source)
    config = _rtc_config(role_arn, target)

    got = _refused(lambda: _put_with_empty_minutes(s3, source, config))
    assert got == _REFUSAL, f"an empty RTC Minutes on a fresh bucket answered {got!r}"
    absent = _refused(lambda: s3.get_bucket_replication(Bucket=source))
    assert absent == (
        "ReplicationConfigurationNotFoundError", "The replication configuration was not found"
    ), f"after the refused put GetBucketReplication answered {absent!r}"

    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
    stored = _stored_rules(ctx, s3, source)
    assert [r["ID"] for r in stored] == ["rtc"], f"the accepted put stored rules {stored!r}"
    rtc = stored[0]["Destination"].get("ReplicationTime")
    assert rtc == {"Status": "Enabled", "Time": {"Minutes": _RTC_MINUTES}}, (
        f"the accepted RTC rule reads back as {rtc!r}"
    )

    got = _refused(lambda: _put_with_empty_minutes(s3, source, config))
    assert got == _REFUSAL, f"an empty RTC Minutes over a stored rule answered {got!r}"
    kept = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert kept == stored, f"the refused put changed the stored rules from {stored!r} to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
