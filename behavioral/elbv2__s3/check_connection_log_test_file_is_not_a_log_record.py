"""connection-log-test-file-is-not-a-log-record."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-log-test-file-is-not-a-log-record"
GROUP = "connection-logs"
SERVICES = ["elbv2", "s3"]

_TAG = {"Key": "sim2real", "Value": "connection-log-test-file-content"}
_DELIVERY_PRINCIPAL = "logdelivery.elasticloadbalancing.amazonaws.com"
_TEST_FILE = "ELBConnectionLogTestFile"
# A connection log entry: 15 or more space-delimited fields, the first an ISO 8601 timestamp.
_RECORD_START = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
_INSTANT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z")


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


def _until(read, done, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _retire_network_piece(fn, *not_found: str):
    """Delete one VPC piece, waiting out the load balancer's interfaces as they detach."""

    def run() -> None:
        pause = 2.0
        for attempt in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run


def _log_bucket(ctx, s3) -> str:
    """A private bucket encrypted with S3-managed keys, emptied and deleted at the end."""
    name = ctx.unique_name("sim2real-xsvc-clt-")
    args = {"Bucket": name}
    # A bucket in us-east-1 takes no LocationConstraint; every other Region names itself.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def _empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_encryption(
        Bucket=name,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    return name


def _private_subnets(ctx, ec2) -> list[str]:
    """A VPC of this check's own with one subnet in each of two available zones."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [_TAG]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_retire_network_piece(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert len(zones) >= 2, f"a load balancer needs two zones; {ctx.region} offers {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.62.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_retire_network_piece(
            lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


def _internal_alb(ctx, elb, subnets) -> dict:
    """An internal Application Load Balancer, deleted and waited out at the end."""
    name = ctx.unique_name("sim2real-xsvc-")[:32].rstrip("-")
    lb = elb.create_load_balancer(
        Name=name, Subnets=subnets, Scheme="internal", Type="application", Tags=[_TAG]
    )["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _gone() -> bool:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    def _delete() -> None:
        elb.delete_load_balancer(LoadBalancerArn=arn)
        _until(_gone, bool, budget_s=300, what="the load balancer disappearing")

    ctx.on_cleanup(_teardown(_delete, "LoadBalancerNotFound"))
    state = _until(
        lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"],
        lambda s: s["Code"] in ("active", "failed"),
        budget_s=600, what="the load balancer finishing provisioning",
    )
    assert state["Code"] == "active", f"the load balancer ended provisioning as {state!r}"
    return lb


def _attributes(elb, arn) -> dict:
    rows = elb.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in rows}


def _keys(s3, bucket) -> list[str]:
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(out)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With no prefix, the connection-log test file sits at AWSLogs/<account>/ELBConnectionLogTestFile
    as one plain line naming the load balancer, not a compressed log file or a log entry.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-connection-logging.html
    """
    elb = ctx.client("elbv2")
    s3 = ctx.client("s3")
    ec2 = ctx.client("ec2")

    bucket = _log_bucket(ctx, s3)
    lb = _internal_alb(ctx, elb, _private_subnets(ctx, ec2))
    arn = lb["LoadBalancerArn"]
    partition = arn.split(":")[1]
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _DELIVERY_PRINCIPAL},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
        }],
    }))

    elb.modify_load_balancer_attributes(LoadBalancerArn=arn, Attributes=[
        {"Key": "connection_logs.s3.enabled", "Value": "true"},
        {"Key": "connection_logs.s3.bucket", "Value": bucket},
    ])
    stored = _attributes(elb, arn)
    got = (stored.get("connection_logs.s3.enabled"), stored.get("connection_logs.s3.bucket"),
           stored.get("connection_logs.s3.prefix"))
    assert got == ("true", bucket, ""), (
        f"connection log attributes (enabled, bucket, prefix) read back as {got!r}, "
        f"expected ('true', {bucket!r}, '')"
    )

    expected_key = f"AWSLogs/{ctx.account}/{_TEST_FILE}"
    keys = _until(
        lambda: _keys(s3, bucket), lambda ks: expected_key in ks,
        budget_s=120, what=f"the test file appearing at {expected_key!r}",
    )
    assert keys == [expected_key], f"the bucket holds {keys!r}, expected only {expected_key!r}"

    raw = s3.get_object(Bucket=bucket, Key=expected_key)["Body"].read()
    assert raw[:2] != b"\x1f\x8b", (
        f"the test file starts with the gzip magic bytes {raw[:8]!r}; log files are .log.gz, "
        f"the test file is not one"
    )
    text = raw.decode("utf-8")
    assert text.strip(), f"the test file is {len(raw)} bytes with no text: {raw[:80]!r}"
    records = [
        line for line in text.splitlines()
        if _RECORD_START.match(line) and len(line.split(" ")) >= 15
    ]
    assert records == [], f"the test file carries connection-log-shaped entries: {records[:3]!r}"
    lb_id = arn.split(":loadbalancer/", 1)[1]
    lead = f"Enable ConnectionLog for ELB: {lb_id} at "
    assert text.startswith(lead) and _INSTANT.fullmatch(text[len(lead):].strip()), (
        f"the test file reads {text[:200]!r}, expected {lead!r} followed by an ISO 8601 instant"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
