"""opensearch-destination-without-domain-or-endpoint-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opensearch-destination-without-domain-or-endpoint-rejected"
GROUP = "validation"
SERVICES = ["firehose"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delivery_role(ctx, iam, bucket: str, domain_arn: str) -> str:
    """A role Firehose may assume, allowed to write to the one bucket and the one domain."""
    role = ctx.unique_name("sim2real-fh-aos-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }, {
            "Effect": "Allow",
            "Action": ["es:DescribeDomain", "es:DescribeDomains", "es:DescribeDomainConfig",
                       "es:ESHttpGet", "es:ESHttpPost", "es:ESHttpPut"],
            "Resource": [domain_arn, f"{domain_arn}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="delivery", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="delivery"), "NoSuchEntity"))
    return arn


def _create_domain(ctx, aos, name: str) -> str:
    """A one-node domain that only signed requests from this account may reach; returns its ARN."""
    arn = f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}"
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "es:*",
            "Resource": f"{arn}/*",
        }],
    }
    aos.create_domain(
        DomainName=name,
        EngineVersion="OpenSearch_2.19",
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                       "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        AccessPolicies=json.dumps(access),
        DomainEndpointOptions={"EnforceHTTPS": True},
        TagList=_TAG,
    )
    return arn


def _wait_domain_endpoint(ctx, aos, name: str) -> str:
    """Poll the domain until it has finished processing and publishes its endpoint."""
    left = ctx.time_left()
    budget_s = min(1300.0, left - 420.0) if left is not None else 1300.0
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = aos.describe_domain(DomainName=name)["DomainStatus"]
        if status.get("Endpoint") and not status.get("Processing") and status.get("Created"):
            return status["Endpoint"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the domain published no endpoint within {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_domain(aos, name: str) -> None:
    """Delete the domain, then poll until AWS reports it deleted or gone.

    Nothing else uses the domain, so its removal may finish after the check.
    """
    try:
        aos.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 180
    pause = 2.0
    while time.monotonic() < deadline:
        try:
            status = aos.describe_domain(DomainName=name)["DomainStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status.get("Deleted"):
            return
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"domain {name!r} was not marked deleted 180 s after its delete")


def _create_when_role_visible(fh, **kwargs) -> dict:
    """CreateDeliveryStream, retried while a new role is not yet assumable by Firehose."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _delete_stream_and_wait(fh, name: str) -> None:
    """Delete the stream, then poll until it is gone so its role and bucket outlive it."""
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} was still present 240 s after its delete")


def _wait_active(fh, name: str) -> dict:
    """Poll the stream to a terminal status and return its description."""
    deadline = time.monotonic() + 180
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] in ("ACTIVE", "CREATING_FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {desc['DeliveryStreamStatus']!r} after 180 s")
        time.sleep(2)


def _stream_names(fh) -> set[str]:
    names: set[str] = set()
    start = None
    while True:
        kwargs = {"Limit": 100}
        if start:
            kwargs["ExclusiveStartDeliveryStreamName"] = start
        page = fh.list_delivery_streams(**kwargs)
        names.update(page["DeliveryStreamNames"])
        if not page.get("HasMoreDeliveryStreams") or not page["DeliveryStreamNames"]:
            return names
        start = page["DeliveryStreamNames"][-1]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An OpenSearch Service destination naming neither DomainARN nor ClusterEndpoint is refused
    at create and no stream appears, while the same destination naming the endpoint of an
    existing domain is created.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_AmazonopensearchserviceDestinationConfiguration.html
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    aos = ctx.client("opensearch")

    # The domain provisions while the bucket and role are made; its delete runs last,
    # after the stream that names it is gone.
    domain = ctx.unique_name("fhaos-")
    ctx.on_cleanup(lambda: _delete_domain(aos, domain))
    domain_arn = _create_domain(ctx, aos, domain)

    bucket = ctx.unique_name("sim2real-fh-aos-")
    create_args = {"Bucket": bucket}
    # us-east-1 is the S3 default Region and refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    role_arn = _delivery_role(ctx, iam, bucket, domain_arn)
    bucket_arn = f"arn:aws:s3:::{bucket}"

    def destination(**target) -> dict:
        return {
            "RoleARN": role_arn,
            "IndexName": "readings",
            "S3BackupMode": "FailedDocumentsOnly",
            "S3Configuration": {"RoleARN": role_arn, "BucketARN": bucket_arn},
            **target,
        }

    # The check's own domain, named by endpoint only; no record is ever put to it.
    endpoint = "https://" + _wait_domain_endpoint(ctx, aos, domain)
    control = ctx.unique_name("sim2real-fh-aos-ok-")
    ctx.on_cleanup(lambda: _delete_stream_and_wait(fh, control))
    _create_when_role_visible(
        fh, DeliveryStreamName=control, DeliveryStreamType="DirectPut", Tags=_TAG,
        AmazonopensearchserviceDestinationConfiguration=destination(ClusterEndpoint=endpoint),
    )
    described = _wait_active(fh, control)
    assert described["DeliveryStreamStatus"] == "ACTIVE", (
        f"the control stream ended {described['DeliveryStreamStatus']!r}, expected 'ACTIVE'"
    )
    stored = described["Destinations"][0].get("AmazonopensearchserviceDestinationDescription", {})
    assert stored.get("ClusterEndpoint") == endpoint, (
        f"the control stream stored ClusterEndpoint {stored.get('ClusterEndpoint')!r}, "
        f"expected {endpoint!r}"
    )
    assert "DomainARN" not in stored, "the control stream reports a DomainARN it was never given"

    refused = ctx.unique_name("sim2real-fh-aos-bad-")
    ctx.on_cleanup(lambda: _delete_stream_and_wait(fh, refused))
    got = _refusal(lambda: fh.create_delivery_stream(
        DeliveryStreamName=refused, DeliveryStreamType="DirectPut", Tags=_TAG,
        AmazonopensearchserviceDestinationConfiguration=destination(),
    ))
    expected = (
        "InvalidArgumentException",
        "Provide either the Elasticsearch cluster endpoint or domain arn. "
        "Must specify cluster endpoint for cross account Elasticsearch cluster.",
    )
    assert got == expected, f"a destination with no domain was answered {got!r}, expected {expected!r}"

    names = _stream_names(fh)
    assert control in names, "the control stream is missing from ListDeliveryStreams"
    assert refused not in names, "the refused stream name is listed: the create took effect"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
