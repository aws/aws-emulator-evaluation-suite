"""elasticsearch-retry-duration-defaults-and-survives-an-update-that-omits-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "elasticsearch-retry-duration-defaults-and-survives-an-update-that-omits-it"
GROUP = "destination-update"
SERVICES = ["firehose"]

_DEFAULT_RETRY_S = 300
_SET_RETRY_S = 120


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhesrt-").lower()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def _drop():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, bucket: str, domain_arn: str) -> str:
    name = ctx.unique_name("sim2real-fhesrt-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop():
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["es:DescribeElasticsearchDomain", "es:DescribeElasticsearchDomains",
                        "es:DescribeElasticsearchDomainConfig", "es:DescribeDomain",
                        "es:DescribeDomains", "es:DescribeDomainConfig",
                        "es:ESHttpPost", "es:ESHttpPut", "es:ESHttpGet"],
             "Resource": [domain_arn, f"{domain_arn}/*"]},
            {"Effect": "Allow",
             "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                        "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="index-and-backup", PolicyDocument=json.dumps(access))
    return arn


def _domain(ctx, osc, name: str, domain_arn: str, role_arn: str) -> None:
    """The smallest single-node Elasticsearch-engine domain, open only to the delivery role."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": role_arn},
                       "Action": "es:ESHttp*", "Resource": f"{domain_arn}/*"}],
    }
    delay = 2.0
    for attempt in range(10):
        try:
            osc.create_domain(
                DomainName=name,
                EngineVersion="Elasticsearch_7.10",
                ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                               "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
                EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
                DomainEndpointOptions={"EnforceHTTPS": True},
                AccessPolicies=json.dumps(policy),
                TagList=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A just-created role can be refused as a policy principal until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidTypeException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    ctx.on_cleanup(_teardown(lambda: osc.delete_domain(DomainName=name), "ResourceNotFoundException"))
    deadline = time.monotonic() + _cap(ctx, 1800.0)
    delay = 2.0
    while True:
        status = osc.describe_domain(DomainName=name)["DomainStatus"]
        if status.get("Endpoint") and not status["Processing"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain not ready: Processing={status['Processing']!r}, "
                                 f"endpoint published={bool(status.get('Endpoint'))}")
        time.sleep(delay)  # poll-interval: a new domain takes many minutes to publish its endpoint
        delay = min(delay * 2, 30.0)


def _create_retrying(fh, **kwargs):
    """CreateDeliveryStream, retried while the new role is not yet assumable by Firehose."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "InvalidArgumentException" and "assume" in err.get("Message", "")
            if not retryable or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _remove_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"Firehose stream still present 45 s after its delete: {name}")


def _settled(ctx, fh, name: str, *, after: str | None) -> dict:
    """The stream description once ACTIVE and, when ``after`` is given, past that version."""
    deadline = time.monotonic() + _cap(ctx, 300.0)
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE" and desc["VersionId"] != after:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stream at status {desc['DeliveryStreamStatus']!r}, "
                                 f"version {desc['VersionId']!r} (waiting past {after!r})")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Elasticsearch destination created without RetryOptions retries for 300 s; an update
    that sets it takes effect, and a later update that omits it keeps the value it set.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_ElasticsearchDestinationUpdate.html
    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_UpdateDestination.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    osc = ctx.client("opensearch")
    fh = ctx.client("firehose")

    bucket = _bucket(ctx, s3)
    domain = ctx.unique_name("sim2real-es-").lower()[:28]
    domain_arn = f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{domain}"
    role_arn = _role(ctx, iam, bucket, domain_arn)
    _domain(ctx, osc, domain, domain_arn, role_arn)

    name = ctx.unique_name("sim2real-fhesrt-")
    _create_retrying(
        fh,
        DeliveryStreamName=name,
        DeliveryStreamType="DirectPut",
        ElasticsearchDestinationConfiguration={
            "RoleARN": role_arn,
            "DomainARN": domain_arn,
            "IndexName": "events",
            "BufferingHints": {"IntervalInSeconds": 60, "SizeInMBs": 1},
            "S3BackupMode": "FailedDocumentsOnly",
            "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, name), "ResourceNotFoundException"))

    created = _settled(ctx, fh, name, after=None)
    dest = created["Destinations"][0]
    es = dest["ElasticsearchDestinationDescription"]
    assert es["DomainARN"] == domain_arn, "the destination does not name the domain it was created with"
    assert es["RetryOptions"] == {"DurationInSeconds": _DEFAULT_RETRY_S}, (
        f"omitted RetryOptions stored as {es.get('RetryOptions')!r}, want {_DEFAULT_RETRY_S} s"
    )
    destination_id = dest["DestinationId"]
    assert re.fullmatch(r"destinationId-\d+", destination_id), f"destination id {destination_id!r}"

    fh.update_destination(
        DeliveryStreamName=name,
        CurrentDeliveryStreamVersionId=created["VersionId"],
        DestinationId=destination_id,
        ElasticsearchDestinationUpdate={"RetryOptions": {"DurationInSeconds": _SET_RETRY_S}},
    )
    first = _settled(ctx, fh, name, after=created["VersionId"])
    es = first["Destinations"][0]["ElasticsearchDestinationDescription"]
    assert es["RetryOptions"] == {"DurationInSeconds": _SET_RETRY_S}, (
        f"after setting {_SET_RETRY_S} s the destination reports {es.get('RetryOptions')!r}"
    )

    fh.update_destination(
        DeliveryStreamName=name,
        CurrentDeliveryStreamVersionId=first["VersionId"],
        DestinationId=destination_id,
        ElasticsearchDestinationUpdate={"IndexName": "events-renamed"},
    )
    second = _settled(ctx, fh, name, after=first["VersionId"])
    es = second["Destinations"][0]["ElasticsearchDestinationDescription"]
    assert es["IndexName"] == "events-renamed", f"index rename not applied: {es['IndexName']!r}"
    assert es["RetryOptions"] == {"DurationInSeconds": _SET_RETRY_S}, (
        f"an update without RetryOptions left {es.get('RetryOptions')!r}, "
        f"not the {_SET_RETRY_S} s set before it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
