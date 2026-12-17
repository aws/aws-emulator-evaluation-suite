"""network-activity-selector-naming-an-error-code-other-than-vpce-access-denied-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-activity-selector-naming-an-error-code-other-than-vpce-access-denied-rejected"
GROUP = "network-activity"
SERVICES = ["cloudtrail", "ec2"]

_ENDPOINT_GONE_S = 120.0
_MESSAGE = "The errorCode field value is not valid."


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises on the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    """Delete the endpoint and wait until EC2 reports it deleted or no longer lists it."""
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    deadline = time.monotonic() + _ENDPOINT_GONE_S
    while True:
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"].lower() == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"VPC endpoint still {found[0]['State']!r} after its delete")
        time.sleep(2.0)


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _selector(endpoint_id: str, error_code_field: dict) -> list[dict]:
    return [{
        "Name": "Denied S3 calls through one endpoint",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["NetworkActivity"]},
            {"Field": "eventSource", "Equals": ["s3.amazonaws.com"]},
            dict(error_code_field, Field="errorCode"),
            {"Field": "vpcEndpointId", "Equals": [endpoint_id]},
        ],
    }]


def _s3_gateway_service(ec2) -> str:
    """The Region's S3 gateway endpoint service name, as EC2 lists it."""
    names = []
    pages = ec2.get_paginator("describe_vpc_endpoint_services").paginate(
        Filters=[{"Name": "service-type", "Values": ["Gateway"]}]
    )
    for page in pages:
        names.extend(d["ServiceName"] for d in page["ServiceDetails"]
                     if d["ServiceName"].endswith(".s3"))
    assert len(names) == 1, f"expected one S3 gateway endpoint service, EC2 listed {names!r}"
    return names[0]


def _trail(ctx, s3, ct, partition: str) -> str:
    """A trail of the check's own, writing to a bucket of its own; returns the trail ARN."""
    bucket = ctx.unique_name("sim2real-xsvc-na")
    name = ctx.unique_name("sim2real-xsvc-na")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{name}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
            {"Sid": "Write", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))
    made = ct.create_trail(Name=name, S3BucketName=bucket,
                           TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=name), "TrailNotFoundException"))
    assert made["TrailARN"] == trail_arn, f"CreateTrail answered ARN {made['TrailARN']!r}"
    return trail_arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NetworkActivity selector filtering errorCode on AccessDenied is refused, since
    VpceAccessDenied is its one valid value; the trail keeps its selectors and accepts that one.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-network-events-with-cloudtrail.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    vpc_id = ctx.network().vpc_id
    endpoint = ec2.create_vpc_endpoint(
        VpcEndpointType="Gateway", VpcId=vpc_id, ServiceName=_s3_gateway_service(ec2),
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-na")},
        ]}],
    )["VpcEndpoint"]
    endpoint_id = endpoint["VpcEndpointId"]
    ctx.on_cleanup(_teardown(lambda: _delete_endpoint(ec2, endpoint_id),
                             "InvalidVpcEndpointId.NotFound"))
    assert re.fullmatch(r"vpce-[0-9a-f]+", endpoint_id), (
        f"CreateVpcEndpoint answered an id of shape {endpoint_id!r}, not vpce- and hex digits"
    )

    trail_arn = _trail(ctx, s3, ct, partition)
    before = ct.get_event_selectors(TrailName=trail_arn)
    assert "AdvancedEventSelectors" not in before, (
        f"a new trail already holds advanced selectors {before['AdvancedEventSelectors']!r}"
    )
    default = before["EventSelectors"]

    other = _selector(endpoint_id, {"Equals": ["AccessDenied"]})
    got = _refusal(lambda: ct.put_event_selectors(TrailName=trail_arn,
                                                  AdvancedEventSelectors=other))
    assert got == ("InvalidEventSelectorsException", _MESSAGE), (
        f"an AccessDenied errorCode selector answered {got!r}"
    )
    kept = ct.get_event_selectors(TrailName=trail_arn)
    assert "AdvancedEventSelectors" not in kept and kept["EventSelectors"] == default, (
        f"after the refusal the trail holds {kept!r}, not its earlier selectors {default!r}"
    )

    valid = _selector(endpoint_id, {"Equals": ["VpceAccessDenied"]})
    put = ct.put_event_selectors(TrailName=trail_arn, AdvancedEventSelectors=valid)
    assert put["AdvancedEventSelectors"] == valid, (
        f"the VpceAccessDenied value answered {put['AdvancedEventSelectors']!r}"
    )
    stored = ct.get_event_selectors(TrailName=trail_arn)
    assert stored.get("AdvancedEventSelectors") == valid, (
        f"GetEventSelectors after the VpceAccessDenied value returned {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
