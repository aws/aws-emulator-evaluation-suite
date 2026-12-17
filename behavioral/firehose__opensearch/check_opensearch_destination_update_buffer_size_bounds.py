"""opensearch-destination-update-buffer-size-bounds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opensearch-destination-update-buffer-size-bounds"
GROUP = "limits"
SERVICES = ["firehose", "opensearch"]

_ENGINE = "OpenSearch_2.11"
_TOO_LARGE = (
    "1 validation error detected: Value at "
    "'amazonopensearchserviceDestinationUpdate.bufferingHints.sizeInMBs' failed to satisfy "
    "constraint: Member must have value less than or equal to 100"
)
_TOO_SMALL = (
    "1 validation error detected: Value at "
    "'amazonopensearchserviceDestinationUpdate.bufferingHints.sizeInMBs' failed to satisfy "
    "constraint: Member must have value greater than or equal to 1"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    keys = [{"Key": o["Key"]} for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
    if keys:
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
        if errors:
            raise AssertionError(f"{len(errors)} backup object(s) could not be deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _domain_ready(ctx, es, name: str) -> str:
    """Poll until the domain has finished creating; return its ARN."""
    delay = 1.0
    while True:
        status = es.describe_domain(DomainName=name)["DomainStatus"]
        if status.get("Endpoint") and not status.get("Processing"):
            return status["ARN"]
        if (ctx.time_left() or 900.0) < 240:
            raise AssertionError(f"domain still processing with {(ctx.time_left() or 900.0):.0f}s left: {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _create_domain(es, name: str, access_policy: str) -> None:
    """Create the domain, waiting out the window in which its policy's new role principal is unknown."""
    for attempt in range(8):
        try:
            es.create_domain(
                DomainName=name, EngineVersion=_ENGINE,
                ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1},
                EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
                DomainEndpointOptions={"EnforceHTTPS": True},
                AccessPolicies=access_policy,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTypeException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)


def _create_stream(firehose, name: str, config: dict) -> None:
    """Create the stream, waiting out the window in which the new role is not yet assumable."""
    for attempt in range(8):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                AmazonopensearchserviceDestinationConfiguration=config,
            )
            return
        except ClientError as exc:
            role_pending = config["RoleARN"] in exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or not role_pending or attempt == 7:
                raise
            time.sleep(5 * (attempt + 1))


def _stream_active(ctx, firehose, name: str) -> dict:
    delay = 1.0
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            return desc
        if desc["DeliveryStreamStatus"] == "CREATING_FAILED" or (ctx.time_left() or 900.0) < 180:
            raise AssertionError(f"stream did not reach ACTIVE: {desc['DeliveryStreamStatus']!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _delete_stream(firehose, name: str) -> None:
    """Delete the stream and wait until it no longer describes, before its role and domain go."""
    firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    delay = 1.0
    for _ in range(30):
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"stream {name} still describes after its delete")


def _opensearch_hints(desc: dict) -> tuple[dict, str]:
    dest = desc["Destinations"][0]
    return dest["AmazonopensearchserviceDestinationDescription"]["BufferingHints"], desc["VersionId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An OpenSearch destination's buffer size is updated to 1 MB and created at 100 MB, while
    UpdateDestination refuses 101 and 0 and leaves the stored size and version unchanged.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_AmazonopensearchserviceBufferingHints.html
    """
    iam, s3, es = ctx.client("iam"), ctx.client("s3"), ctx.client("opensearch")
    firehose = ctx.client("firehose")
    raw = ctx.client("firehose", config=Config(parameter_validation=False))

    bucket = ctx.unique_name("sim2real-xsvc-fhos-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-xsvc-fhos-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    domain = ctx.unique_name("sim2real-fhos-")
    domain_arn = f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{domain}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                                       "s3:AbortMultipartUpload", "s3:GetObject"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["es:DescribeDomain", "es:DescribeDomains", "es:DescribeDomainConfig",
                                       "es:ESHttpPost", "es:ESHttpPut", "es:ESHttpGet"],
         "Resource": [domain_arn, f"{domain_arn}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="index-and-backup", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="index-and-backup"),
                             "NoSuchEntity"))

    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": role_arn}, "Action": "es:ESHttp*",
        "Resource": f"{domain_arn}/*"}]}
    _create_domain(es, domain, json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: es.delete_domain(DomainName=domain), "ResourceNotFoundException"))
    assert _domain_ready(ctx, es, domain) == domain_arn, "domain ARN differs from its documented form"

    stream = ctx.unique_name("sim2real-xsvc-fhos-")
    config = {"RoleARN": role_arn, "DomainARN": domain_arn, "IndexName": "readings",
              "BufferingHints": {"SizeInMBs": 100, "IntervalInSeconds": 60},
              "S3BackupMode": "FailedDocumentsOnly",
              "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}"}}
    _create_stream(firehose, stream, config)
    ctx.on_cleanup(_teardown(lambda: _delete_stream(firehose, stream), "ResourceNotFoundException"))
    desc = _stream_active(ctx, firehose, stream)
    hints, version = _opensearch_hints(desc)
    assert hints == {"SizeInMBs": 100, "IntervalInSeconds": 60}, f"created hints read back {hints!r}"
    assert version == "1", f"a new stream's VersionId is {version!r}"
    dest_id = desc["Destinations"][0]["DestinationId"]

    def update(size: int, current: str):
        return raw.update_destination(
            DeliveryStreamName=stream, CurrentDeliveryStreamVersionId=current, DestinationId=dest_id,
            AmazonopensearchserviceDestinationUpdate={
                "BufferingHints": {"SizeInMBs": size, "IntervalInSeconds": 60}},
        )

    code, message = _refusal(lambda: update(101, "1"))
    assert (code, message) == ("ValidationException", _TOO_LARGE), f"101 MB refused as {code!r}: {message!r}"
    hints, version = _opensearch_hints(_stream_active(ctx, firehose, stream))
    assert (hints["SizeInMBs"], version) == (100, "1"), (
        f"the 101 MB refusal changed the stream: size {hints['SizeInMBs']!r}, version {version!r}"
    )

    update(1, "1")
    hints, version = _opensearch_hints(_stream_active(ctx, firehose, stream))
    assert hints == {"SizeInMBs": 1, "IntervalInSeconds": 60}, f"updated hints read back {hints!r}"
    assert version == "2", f"the accepted update left VersionId {version!r}"

    code, message = _refusal(lambda: update(0, "2"))
    assert (code, message) == ("ValidationException", _TOO_SMALL), f"0 MB refused as {code!r}: {message!r}"
    hints, version = _opensearch_hints(_stream_active(ctx, firehose, stream))
    assert (hints["SizeInMBs"], version) == (1, "2"), (
        f"a refused update changed the stream: size {hints['SizeInMBs']!r}, version {version!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
