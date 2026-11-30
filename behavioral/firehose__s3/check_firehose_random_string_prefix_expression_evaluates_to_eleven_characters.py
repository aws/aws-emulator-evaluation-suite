"""firehose-random-string-prefix-expression-evaluates-to-eleven-characters."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firehose-random-string-prefix-expression-evaluates-to-eleven-characters"
GROUP = "prefixes"
SERVICES = ['firehose', 's3']

_FIREHOSE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_TAGS = [{"Key": "sim2real", "Value": "true"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is a not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last result: {last!r}")


def _empty_and_delete_bucket(s3, name: str) -> None:
    """Delete every object version, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            targets = [
                {"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if targets:
                failed = s3.delete_objects(Bucket=name, Delete={"Objects": targets}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create_bucket(ctx) -> str:
    """Create a tagged destination bucket and register its teardown."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-fh-dst-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda n=name: _empty_and_delete_bucket(s3, n))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAGS})
    return name


def _delete_role(iam, name: str) -> None:
    try:
        for pn in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=pn)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_role(ctx, actions: list, resources: list) -> str:
    """Create a role Firehose can assume with an inline policy; register its teardown."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fh-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_FIREHOSE_TRUST), Tags=_TAGS
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _delete_role(iam, n))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="delivery",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}],
            }
        ),
    )
    return arn


_S3_ACTIONS = [
    "s3:AbortMultipartUpload",
    "s3:GetBucketLocation",
    "s3:GetObject",
    "s3:ListBucket",
    "s3:ListBucketMultipartUploads",
    "s3:PutObject",
]


def _stream_gone(fh, name: str) -> bool:
    try:
        fh.describe_delivery_stream(DeliveryStreamName=name)
        return False
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise


def _delete_stream(fh, name: str) -> None:
    """Delete the stream, then wait until it is gone so it writes nothing after its role and bucket."""
    _teardown(lambda: fh.delete_delivery_stream(DeliveryStreamName=name), "ResourceNotFoundException")()
    _poll_until(
        lambda: _stream_gone(fh, name),
        bool,
        timeout_s=300,
        interval_s=5,
        description=f"delivery stream {name} deleted",
    )


def _create_stream(ctx, name: str, **kwargs) -> dict:
    """Create a delivery stream (retrying the IAM-propagation assume-role race); wait for ACTIVE."""
    fh = ctx.client("firehose")
    deadline = time.monotonic() + 90
    while True:
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, Tags=_TAGS, **kwargs)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (
                err["Code"] == "InvalidArgumentException"
                and "assume role" in err.get("Message", "").lower()
                and time.monotonic() < deadline
            ):
                time.sleep(5)
                continue
            raise
    ctx.on_cleanup(lambda: _delete_stream(fh, name))
    return _poll_until(
        lambda: fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"],
        lambda d: d["DeliveryStreamStatus"] == "ACTIVE",
        timeout_s=300,
        interval_s=5,
        description=f"delivery stream {name} reaches ACTIVE",
    )


def _keys(ctx, bucket: str, prefix: str) -> list:
    s3 = ctx.client("s3")
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


def _deliver_one(ctx, prefix: str) -> tuple:
    """Stream with the given Prefix and zero buffering; put one record; return (bucket, key)."""
    bucket = _create_bucket(ctx)
    role = _create_role(ctx, _S3_ACTIONS, [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"])
    name = ctx.unique_name("sim2real-fh-pfx-")
    _create_stream(
        ctx,
        name,
        DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration={
            "RoleARN": role,
            "BucketARN": f"arn:aws:s3:::{bucket}",
            "Prefix": prefix,
            "ErrorOutputPrefix": "errors/!{firehose:error-output-type}/",
            "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
        },
    )
    ctx.client("firehose").put_record(
        DeliveryStreamName=name, Record={"Data": (ctx.unique_name("rec-") + "\n").encode()}
    )
    root = prefix.split("/", 1)[0] + "/"
    keys = _poll_until(
        lambda: _keys(ctx, bucket, root),
        lambda k: len(k) > 0,
        timeout_s=420,
        interval_s=5,
        description=f"a delivered object under s3://{bucket}/{root}",
    )
    return bucket, keys[0]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """!{firehose:random-string} in a Prefix evaluates to a random string of 11 characters.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/s3-prefixes.html
    """
    _bucket, key = _deliver_one(ctx, "rnd/!{firehose:random-string}/")
    parts = key.split("/")
    assert parts[0] == "rnd", f"delivered key {key!r} does not start with the literal 'rnd/'"
    segment = parts[1]
    assert "!{" not in segment, f"the expression was not evaluated: key {key!r}"
    assert len(segment) == 11, (
        f"random-string evaluated to {segment!r} ({len(segment)} chars); expected 11 characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
