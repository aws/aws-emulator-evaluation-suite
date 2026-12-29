"""vpc-origin-creates-a-cloudfront-service-security-group-in-the-load-balancers-vpc."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-origin-creates-a-cloudfront-service-security-group-in-the-load-balancers-vpc"
GROUP = "vpc-origins"
SERVICES = ["cloudfront", "ec2", "elbv2"]

#: CloudFront's control plane is global and signed in us-east-1; the VPC and ALB live in ctx.region.
CLOUDFRONT_REGION = "us-east-1"

_ALB_ACTIVE_BUDGET_S = 600.0
#: The teardown budget assumed when no runner sets one (outside a run).
_TEARDOWN_BUDGET_S = 1500.0


def _teardown_deadline(ctx) -> float:
    """The one monotonic deadline every teardown step shares: the runner's teardown budget."""
    left = ctx.time_left()
    return time.monotonic() + (_TEARDOWN_BUDGET_S if left is None else left) - 15.0


def _poll_until(probe, predicate, *, timeout_s, interval_s=10.0, description="condition"):
    """Bounded retry that RAISES on timeout, never returning a stale last value as success."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {description} after {timeout_s}s (last: {last!r})")


def _retry_dependency_violation(fn, *not_found_codes, deadline, interval_s=5.0):
    """Call ``fn()``; swallow the resource's own not-found codes, retry DependencyViolation."""
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found_codes:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(interval_s)


def _delete_network(ctx, ec2, net):
    """Delete the SG, subnets, the IGW and the VPC this check created, in that dependency order;
    ``net`` is filled in as each is created, so a setup that fails part-way is still torn down."""
    vpc_id = net["vpc"]
    deadline = _teardown_deadline(ctx)
    _poll_until(
        lambda: len(ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]),
        lambda n: n == 0,
        timeout_s=max(1.0, deadline - time.monotonic()),
        interval_s=15.0,
        description=f"every ENI in {vpc_id} to go",
    )
    if net["sg"]:
        _retry_dependency_violation(
            lambda: ec2.delete_security_group(GroupId=net["sg"]),
            "InvalidGroup.NotFound", deadline=deadline,
        )
    for subnet_id in net["subnets"]:
        _retry_dependency_violation(
            lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
            "InvalidSubnetID.NotFound", deadline=deadline,
        )
    if net["igw"]:
        _retry_dependency_violation(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=net["igw"], VpcId=vpc_id),
            "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound", deadline=deadline,
        )
        _retry_dependency_violation(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=net["igw"]),
            "InvalidInternetGatewayID.NotFound", deadline=deadline,
        )
    _retry_dependency_violation(
        lambda: ec2.delete_vpc(VpcId=vpc_id),
        "InvalidVpcID.NotFound", deadline=deadline,
    )


def _delete_load_balancer(ctx, elb, lb_arn) -> None:
    """Delete the ALB and wait until it is gone, so its ENIs clear before the network teardown."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=lb_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return
        raise
    attempts = max(1, int((_teardown_deadline(ctx) - time.monotonic()) / 2))
    elb.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": attempts})


def _delete_vpc_origins(ctx, cf, vo_ids) -> None:
    """Delete every VPC origin in ``vo_ids`` under one shared deadline, so the deploy and delete
    waits overlap instead of adding up: each is deleted once it is Deployed (delete is illegal
    before that), then all are awaited gone. A concurrent not-found is tolerated at every step."""
    deadline = _teardown_deadline(ctx)
    pending, deleting = list(vo_ids), []
    while pending or deleting:
        for vo_id in list(pending):
            try:
                origin = cf.get_vpc_origin(Id=vo_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "EntityNotFound":
                    raise
                pending.remove(vo_id)
                continue
            if origin["VpcOrigin"]["Status"] != "Deployed":
                continue
            try:
                cf.delete_vpc_origin(Id=vo_id, IfMatch=origin["ETag"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "EntityNotFound":
                    raise
            pending.remove(vo_id)
            deleting.append(vo_id)
        for vo_id in list(deleting):
            try:
                cf.get_vpc_origin(Id=vo_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "EntityNotFound":
                    raise
                deleting.remove(vo_id)
        if not (pending or deleting):
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"VPC origins not yet deleted {pending!r} and still deleting {deleting!r} when "
                f"the teardown budget ran out"
            )
        time.sleep(15)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateVpcOrigin for an internal ALB adds one security group to the ALB's VPC while the
    origin deploys: CloudFront-VPCOrigins-Service-SG, tagged aws.cloudfront.vpcorigin=enabled,
    with no ingress rules and all egress.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)

    name = ctx.unique_name("sim2real-vosg-")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"need 2 available AZs in {ctx.region}, found {zones!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    net = {"vpc": vpc_id, "igw": None, "subnets": [], "sg": None}
    ctx.on_cleanup(lambda: _delete_network(ctx, ec2, net))

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway",
                            "Tags": [{"Key": "Name", "Value": name}]}],
    )["InternetGateway"]["InternetGatewayId"]
    net["igw"] = igw_id
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)

    for i, az in enumerate(zones[:2]):
        net["subnets"].append(ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.63.{i + 1}.0/24", AvailabilityZone=az,
            TagSpecifications=[{"ResourceType": "subnet",
                                "Tags": [{"Key": "Name", "Value": name}]}],
        )["Subnet"]["SubnetId"])
    subnet_ids = net["subnets"]

    origin_facing = ec2.describe_managed_prefix_lists(Filters=[{
        "Name": "prefix-list-name", "Values": ["com.amazonaws.global.cloudfront.origin-facing"],
    }])["PrefixLists"][0]["PrefixListId"]
    sg_id = ec2.create_security_group(
        GroupName=name, Description=CHECK, VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "Name", "Value": name}]}],
    )["GroupId"]
    net["sg"] = sg_id
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "PrefixListIds": [{"PrefixListId": origin_facing}],
    }])

    lb_arn = elb.create_load_balancer(
        Name=name[:32].rstrip("-"), Subnets=subnet_ids, SecurityGroups=[sg_id], Scheme="internal",
        Type="application", IpAddressType="ipv4", Tags=[{"Key": "Name", "Value": name}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_load_balancer(ctx, elb, lb_arn))
    elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "200", "ContentType": "text/plain", "MessageBody": name}}],
    )
    _poll_until(
        lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])
        ["LoadBalancers"][0]["State"]["Code"],
        lambda s: s == "active",
        timeout_s=_ALB_ACTIVE_BUDGET_S, interval_s=10.0, description=f"ALB {name} to become active",
    )

    endpoint_config = {
        "Arn": lb_arn, "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "http-only",
    }

    def groups():
        return ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]

    before = {g["GroupId"] for g in groups()}
    assert len(before) == 2, f"the new VPC holds {len(before)} groups before the origin, expected 2"

    vpc_origin_ids = []
    ctx.on_cleanup(lambda: _delete_vpc_origins(ctx, cf, vpc_origin_ids))
    vo = cf.create_vpc_origin(VpcOriginEndpointConfig={"Name": name, **endpoint_config})["VpcOrigin"]
    vpc_origin_ids.append(vo["Id"])

    added = _poll_until(
        lambda: [g for g in groups() if g["GroupId"] not in before],
        lambda gs: len(gs) > 0,
        timeout_s=300, interval_s=2.0, description="CloudFront's group in the ALB's VPC",
    )
    assert len(added) == 1, f"CreateVpcOrigin added {len(added)} groups to the VPC, expected 1"
    group = added[0]
    assert (group["GroupName"], group["Description"]) == (
        "CloudFront-VPCOrigins-Service-SG", "CloudFront configured SecurityGroup"
    ), f"the added group is {group['GroupName']!r} / {group['Description']!r}"
    assert group.get("Tags") == [{"Key": "aws.cloudfront.vpcorigin", "Value": "enabled"}], (
        f"the added group carries tags {group.get('Tags')!r}, expected aws.cloudfront.vpcorigin=enabled"
    )
    assert group["IpPermissions"] == [], f"the added group admits {group['IpPermissions']!r}"
    egress = [
        (p["IpProtocol"], [r["CidrIp"] for r in p["IpRanges"]], p["Ipv6Ranges"],
         p["PrefixListIds"], p["UserIdGroupPairs"])
        for p in group["IpPermissionsEgress"]
    ]
    assert egress == [("-1", ["0.0.0.0/0"], [], [], [])], (
        f"the added group's egress is {egress!r}, expected all traffic to every IPv4 address"
    )
    assert group["VpcId"] == vpc_id, "the added group lives in another VPC"

    # Deployed in the body: a VPC origin is deletable only once deployed, and the teardown's
    # budget then covers the delete alone.
    _poll_until(
        lambda: cf.get_vpc_origin(Id=vo["Id"])["VpcOrigin"]["Status"],
        lambda s: s == "Deployed",
        timeout_s=1200, interval_s=15.0, description="the VPC origin to deploy",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
