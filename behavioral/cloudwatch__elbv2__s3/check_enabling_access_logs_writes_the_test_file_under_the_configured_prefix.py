"""enabling-access-logs-writes-the-test-file-under-the-configured-prefix."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enabling-access-logs-writes-the-test-file-under-the-configured-prefix"
GROUP = "access-log-delivery"
SERVICES = ["cloudwatch", "elbv2", "s3"]
_LOG_DELIVERY_PRINCIPAL = "logdelivery.elasticloadbalancing.amazonaws.com"


@tags("axis:happy-path", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Enabling access logs writes one ELBAccessLogTestFile into the bucket, at
    `<prefix>/AWSLogs/<account>/` -- and with no prefix, at `AWSLogs/<account>/`. Re-enabling
    with a different prefix adds a second test file alongside the first, not in place of it."""
    elb = ctx.client("elbv2")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-alb-")
    bucket = _new_bucket(ctx)
    _grant_log_delivery(s3, bucket)
    alb = _new_alb(ctx, tok)
    assert _objects(s3, bucket) == [], "the minted bucket should start empty"

    _enable_logs(elb, alb["arn"], bucket, "tigris")
    first = f"tigris/AWSLogs/{ctx.account}/ELBAccessLogTestFile"
    keys = _poll(lambda: _objects(s3, bucket), lambda k: k != [], timeout_s=120,
                 description="the test file after enabling with prefix 'tigris'")
    assert keys == [first], f"enabling with prefix 'tigris' wrote {keys!r}, expected exactly [{first!r}]"
    body = s3.get_object(Bucket=bucket, Key=first)["Body"].read()
    assert body.strip() != b"" and not body.startswith(b"\x1f\x8b"), (
        f"the test file should be a non-empty plaintext marker, not a gzip log: {body[:80]!r}")

    _enable_logs(elb, alb["arn"], bucket, "")
    second = f"AWSLogs/{ctx.account}/ELBAccessLogTestFile"
    keys = _poll(lambda: _objects(s3, bucket), lambda k: len(k) > 1, timeout_s=120,
                 description="a second test file after re-enabling with no prefix")
    assert keys == sorted([first, second]), (
        f"re-enabling with an empty prefix should add exactly {second!r}; the bucket holds {keys!r}")


# ===== helpers =====
def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate holds; fail naming the last observation at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)

def _new_bucket(ctx) -> str:
    """A minted log bucket, emptied and deleted on cleanup."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-alblogs-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # the one region that rejects an explicit LocationConstraint
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    return name


def _drop_bucket(s3, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or time.monotonic() >= deadline:
                raise
            time.sleep(5)  # a late log object landed between the empty and the delete; re-empty


def _objects(s3, bucket: str, prefix: str = "") -> list[str]:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(keys)

def _grant_log_delivery(s3, bucket: str, resource_key_prefix: str = "") -> None:
    """The bucket policy ELB access logging needs: the log-delivery service principal may PutObject
    under ``resource_key_prefix`` (the whole bucket when empty)."""
    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "AlbAccessLogDelivery", "Effect": "Allow",
        "Principal": {"Service": _LOG_DELIVERY_PRINCIPAL},
        "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{bucket}/{resource_key_prefix}*"}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

def _network(ctx) -> tuple[str, list[str]]:
    """The run's shared network and one public subnet in each of two AZs (an ALB needs two)."""
    net = ctx.network()
    assert len(net.subnet_ids) >= 2, (
        f"the shared network {net.vpc_id!r} has subnets in {net.availability_zones!r}, need 2 AZs"
    )
    return net.vpc_id, net.subnet_ids[:2]



def _new_alb(ctx, tok: str) -> dict:
    """An internet-facing ALB in the shared network behind a minted security group (port 80 open).

    The SG's delete is registered first, so LIFO deletes the ALB, waits for it to be gone, and only
    then retries the SG past the DependencyViolation its released ENIs hold for a few seconds."""
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    vpc, subnets = _network(ctx)
    sg = ec2.create_security_group(
        GroupName=tok, Description="sim2real ALB 5xx diagnosis", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}])["GroupId"]
    ctx.on_cleanup(lambda: _drop_sg(ec2, sg))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()]}])
    lb = elb.create_load_balancer(Name=tok, Subnets=subnets, SecurityGroups=[sg],
                                  Scheme="internet-facing", Type="application",
                                  Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])
    lb = lb["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _drop_alb(elb, arn))
    return {"arn": arn, "dns": lb["DNSName"], "name": tok, "vpc": vpc,
            "dim": arn.split(":loadbalancer/", 1)[1]}


def _drop_alb(elb, arn: str) -> None:
    """Delete the listeners FIRST (measured: a target group can stay ResourceInUse for over 120 s
    after its load balancer is gone when the listener goes down with it), then the load balancer."""
    try:
        for listener in elb.describe_listeners(LoadBalancerArn=arn)["Listeners"]:
            elb.delete_listener(ListenerArn=listener["ListenerArn"])
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"load balancer {arn} still described after 300s")


def _drop_sg(ec2, sg: str) -> None:
    deadline = time.monotonic() + 300
    while True:
        try:
            ec2.delete_security_group(GroupId=sg)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(2)  # the deleted ALB's ENIs are released asynchronously


def _attrs(elb, arn: str) -> dict:
    return {a["Key"]: a["Value"] for a in
            elb.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]}


def _enable_logs(elb, arn: str, bucket: str, prefix: str | None) -> None:
    attrs = [{"Key": "access_logs.s3.enabled", "Value": "true"},
             {"Key": "access_logs.s3.bucket", "Value": bucket}]
    if prefix is not None:
        attrs.append({"Key": "access_logs.s3.prefix", "Value": prefix})
    elb.modify_load_balancer_attributes(LoadBalancerArn=arn, Attributes=attrs)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
