"""update-destination-expression-prefix-without-error-prefix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-expression-prefix-without-error-prefix-rejected"
GROUP = "update-destination"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_PLAIN_PREFIX = "flat/"
_DATED_PREFIX = "dated/!{timestamp:yyyy}/"
_ERROR_PREFIX = "failed/!{firehose:error-output-type}/"
_READY_BUDGET_S = 300.0


def _role_not_ready(message: str) -> bool:
    """Firehose's answers while a just-created role has not yet reached it."""
    return "unable to assume role" in message or "security token included" in message


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        held = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if held:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": held, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _remove_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still present 240 s after delete")


def _s3_target(desc: dict) -> dict:
    return desc["Destinations"][0]["ExtendedS3DestinationDescription"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateDestination refuses a Prefix with a timestamp expression when no ErrorOutputPrefix is
    set, leaving the stream unchanged; the same Prefix with an ErrorOutputPrefix is applied.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/s3-prefixes.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")

    bucket = ctx.unique_name("sim2real-fhpfx-")
    if ctx.region == "us-east-1":  # the one Region whose CreateBucket takes no LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    role = ctx.unique_name("sim2real-fhpfx-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put-objects", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}))

    name = ctx.unique_name("sim2real-fhpfx-")
    # A prefix with no expression needs no ErrorOutputPrefix, so the stream starts without one.
    dest = {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}", "Prefix": _PLAIN_PREFIX,
            "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60}}
    for attempt in range(10):
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                      ExtendedS3DestinationConfiguration=dest, Tags=[_TAG])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidArgumentException" or not _role_not_ready(err["Message"])
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, name), "ResourceNotFoundException"))

    deadline = time.monotonic() + min(_READY_BUDGET_S, (ctx.time_left() or 900.0) - 90)
    while (desc := fh.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"])["DeliveryStreamStatus"] != "ACTIVE":
        assert desc["DeliveryStreamStatus"] == "CREATING", (
            f"stream left CREATING for {desc['DeliveryStreamStatus']!r}")
        assert time.monotonic() < deadline, "stream never reached ACTIVE"
        time.sleep(2)
    version = desc["VersionId"]
    dest_id = desc["Destinations"][0]["DestinationId"]
    assert "ErrorOutputPrefix" not in _s3_target(desc), (
        f"a stream created without ErrorOutputPrefix describes "
        f"{_s3_target(desc).get('ErrorOutputPrefix')!r}")

    def update(change: dict):
        return lambda: fh.update_destination(
            DeliveryStreamName=name, CurrentDeliveryStreamVersionId=version,
            DestinationId=dest_id, ExtendedS3DestinationUpdate=change)

    got = _refused(update({"Prefix": _DATED_PREFIX}))
    assert got == ("InvalidArgumentException",
                   "The supplied prefix(es) do not satisfy the following constraint: "
                   "ErrorOutputPrefix cannot be null or empty when Prefix contains expressions"), (
        f"an expression Prefix with no ErrorOutputPrefix answered {got!r}")

    unchanged = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
    assert unchanged["VersionId"] == version, (
        f"the refused update moved VersionId from {version!r} to {unchanged['VersionId']!r}")
    assert _s3_target(unchanged)["Prefix"] == _PLAIN_PREFIX, (
        f"the refused update changed Prefix to {_s3_target(unchanged)['Prefix']!r}")

    update({"Prefix": _DATED_PREFIX, "ErrorOutputPrefix": _ERROR_PREFIX})()
    applied = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
    assert int(applied["VersionId"]) == int(version) + 1, (
        f"the accepted update moved VersionId from {version!r} to {applied['VersionId']!r}")
    target = _s3_target(applied)
    assert (target["Prefix"], target.get("ErrorOutputPrefix")) == (_DATED_PREFIX, _ERROR_PREFIX), (
        f"the accepted update describes Prefix={target['Prefix']!r}, "
        f"ErrorOutputPrefix={target.get('ErrorOutputPrefix')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
