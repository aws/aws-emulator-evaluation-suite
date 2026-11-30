"""access-logs-enable-rejected-without-bucket-policy-grant."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-logs-enable-rejected-without-bucket-policy-grant"
GROUP = "access-log-config"
SERVICES = ["cloudwatch", "elbv2", "s3"]
_LOG_DELIVERY_PRINCIPAL = "logdelivery.elasticloadbalancing.amazonaws.com"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Enabling access logs onto a bucket whose policy does not let the log-delivery principal
    write is refused with InvalidConfigurationRequest; nothing changes and nothing is written.
    Granting the policy then lets the same call succeed.
    """
    elb, s3 = ctx.client("elbv2"), ctx.client("s3")
    tok = ctx.unique_name("sim2real-alb-")
    bucket = _new_bucket(ctx)
    alb = _new_alb(ctx, tok)

    code, message = _error(lambda: _enable_logs(elb, alb["arn"], bucket, "tigris"))
    assert code == "InvalidConfigurationRequest", (
        f"enabling logs onto an ungranted bucket raised {code!r}, expected InvalidConfigurationRequest")
    expected_message = f"Access Denied for bucket: {bucket}. Please check S3bucket permission"
    assert message == expected_message, (
        f"the refusal should read {expected_message!r}, got {message!r}")
    attrs = _attrs(elb, alb["arn"])
    assert (attrs["access_logs.s3.enabled"], attrs["access_logs.s3.bucket"]) == ("false", ""), (
        f"the refused call must not change the attributes: {attrs['access_logs.s3.enabled']!r}, "
        f"{attrs['access_logs.s3.bucket']!r}")
    assert _objects(s3, bucket) == [], "the refused enable must not have written anything"

    # positive control: grant, then the same call succeeds and proves the write
    _grant_log_delivery(s3, bucket)
    _poll(lambda: _try_enable(elb, alb["arn"], bucket), lambda c: c == _SUCCEEDED, timeout_s=120,
          interval_s=5, description="the enable succeeding once the bucket policy grants delivery")
    attrs = _attrs(elb, alb["arn"])
    assert (attrs["access_logs.s3.enabled"], attrs["access_logs.s3.bucket"]) == ("true", bucket), (
        f"after the grant the attributes read {attrs['access_logs.s3.enabled']!r}, "
        f"{attrs['access_logs.s3.bucket']!r}")
    keys = _poll(lambda: _objects(s3, bucket), lambda k: k != [], timeout_s=120,
                 description="the test file after the granted enable")
    assert keys == [f"tigris/AWSLogs/{ctx.account}/ELBAccessLogTestFile"], f"bucket holds {keys!r}"


_SUCCEEDED = "<succeeded>"


def _try_enable(elb, arn: str, bucket: str) -> str:
    """_SUCCEEDED once the enable succeeds, else the refusal's code (the grant is read
    eventually)."""
    try:
        _enable_logs(elb, arn, bucket, "tigris")
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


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

def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. An ACCEPTED call is the strongest divergence, so it fails."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was ACCEPTED; real AWS refuses it")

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

_NET_TEARDOWN_S = 600.0  # a deleted ALB's ENIs hold its subnets and security group for minutes
_NET_TAGS = [{"Key": "sim2real", "Value": "api-and-observability"},
             {"Key": "sim2real:managed", "Value": "true"}]


def _network(ctx) -> tuple[str, list[str]]:
    """A minted VPC with an internet gateway and one public subnet in each of two AZs (an ALB
    needs two). Nothing pre-existing is adopted; every piece is torn down after the ALB is gone."""
    ec2 = ctx.client("ec2")

    def spec(kind):
        return [{"ResourceType": kind, "Tags": list(_NET_TAGS)}]

    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc))
    igw = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_internet_gateway", InternetGatewayId=igw))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _delete_net(ec2, "detach_internet_gateway", InternetGatewayId=igw,
                                       VpcId=vpc))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_route_table", RouteTableId=rtb))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(azs) >= 2, f"{ctx.region} offers availability zones {azs!r}, an ALB needs two"
    subnets = []
    for i, az in enumerate(azs[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.77.{i}.0/24", AvailabilityZone=az,
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_net(ec2, "delete_subnet", SubnetId=s))
        ec2.associate_route_table(RouteTableId=rtb, SubnetId=sid)
        subnets.append(sid)
    return vpc, subnets


def _delete_net(ec2, op: str, **ident) -> None:
    """One network teardown step, retried through the DependencyViolation a deleted ALB's ENIs
    hold; already-gone is done, and anything else -- or the window running out -- raises."""
    deadline = time.monotonic() + _NET_TEARDOWN_S
    while True:
        try:
            getattr(ec2, op)(**ident)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(10)


def _new_alb(ctx, tok: str) -> dict:
    """An internet-facing ALB in a minted VPC behind a minted security group with no inbound rule.

    The SG's delete is registered first, so LIFO deletes the ALB, waits for it to be gone, and only
    then retries the SG past the DependencyViolation its released ENIs hold for a few seconds."""
    ec2, elb = ctx.client("ec2"), ctx.client("elbv2")
    vpc, subnets = _network(ctx)
    sg = ec2.create_security_group(
        GroupName=tok, Description="sim2real ALB 5xx diagnosis", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}])["GroupId"]
    ctx.on_cleanup(lambda: _drop_sg(ec2, sg))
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
    raise AssertionError(f"load balancer {arn} still described 300s after its delete")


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
            time.sleep(10)  # the deleted ALB's ENIs are released asynchronously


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
