"""vpc-domain-and-internal-alb-with-a-security-group-from-another-vpc-rejected."""

from __future__ import annotations

import random
import sys
import time

from behavioral_harness import tags

CHECK = "vpc-domain-and-internal-alb-with-a-security-group-from-another-vpc-rejected"
GROUP = "vpc-placement-rejected"
SERVICES = ["ec2", "elbv2", "opensearch"]


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """An internal ALB and a VPC OpenSearch domain given a security group from another VPC are refused
    (InvalidConfigurationRequest, ValidationException) and leave nothing; swapping in the VPC's own
    group alone gets both accepted in the same subnets, and the deleted domain's ENIs are released."""
    tok = ctx.unique_name("sim2real-sg-")
    ec2, elb, osc = ctx.client("ec2"), ctx.client("elbv2"), ctx.client("opensearch")
    home = _vpc(ctx, f"{tok}-a")
    other = _vpc(ctx, f"{tok}-b")
    code, message = _error(lambda: elb.create_load_balancer(
        Name=tok, Subnets=home["subnets"], SecurityGroups=[other["sg"]], Scheme="internal",
        Type="application"))
    assert code == "InvalidConfigurationRequest", (
        f"CreateLoadBalancer: expected InvalidConfigurationRequest, got {code!r}: {message!r}"
    )
    want = "One or more security groups are invalid"
    assert message == want, f"CreateLoadBalancer refused with {message!r}, expected {want!r}"
    gone, _ = _error(lambda: elb.describe_load_balancers(Names=[tok]))
    assert gone == "LoadBalancerNotFound", f"the refused ALB must not exist, describe answered {gone!r}"

    def domain_request(sg):
        return {"DomainName": tok, "EngineVersion": "OpenSearch_2.11",
                "ClusterConfig": {"InstanceType": "t3.small.search", "InstanceCount": 1},
                "EBSOptions": {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
                "VPCOptions": {"SubnetIds": [home["subnets"][0]], "SecurityGroupIds": [sg]},
                "TagList": [{"Key": "sim2real", "Value": "api-and-observability"}]}

    code, message = _create_domain(ctx, domain_request(other["sg"]))
    assert code == "ValidationException", f"CreateDomain: expected ValidationException, got {code!r}: {message!r}"
    want = "Subnets and security groups must be in the same VPC."
    assert message == want, f"CreateDomain refused with {message!r}, expected {want!r}"
    assert _absent(ctx, tok) == "ResourceNotFoundException", "the refused CreateDomain must leave no domain"

    lb = _alb(ctx, tok, home, "internal")
    assert (lb["Scheme"], lb["VpcId"], lb["SecurityGroups"]) == ("internal", home["vpc"], [home["sg"]]), (
        f"with the VPC's own group the internal ALB should be accepted, it reads "
        f"{lb['Scheme']!r}/{lb['VpcId']!r}/{lb['SecurityGroups']!r}"
    )
    code, status = _create_domain(ctx, domain_request(home["sg"]))
    assert code == "OK", f"with the VPC's own group CreateDomain should be accepted, got {code!r}: {status!r}"
    opts = status["VPCOptions"]
    assert (opts.get("VPCId"), opts.get("SubnetIds"), opts.get("SecurityGroupIds")) == (
        home["vpc"], [home["subnets"][0]], [home["sg"]]), f"the accepted domain's VPCOptions read {opts!r}"
    assert _delete_domain_and_wait(ctx, tok) == "ResourceNotFoundException", (
        f"domain {tok} should be gone within {_DOMAIN_DELETE_DEADLINE_S}s of DeleteDomain"
    )
    # The domain's ENIs outlive it; the subnet and group deletes in cleanup need them released.
    left = _poll(lambda: ec2.describe_network_interfaces(Filters=[
        {"Name": "vpc-id", "Values": [home["vpc"]]},
        {"Name": "description", "Values": [f"ES {tok}"]}])["NetworkInterfaces"],
        lambda e: e == [], timeout_s=_budget_s(ctx, 900), interval_s=2, ctx=ctx,
        description=f"the ENIs of deleted domain {tok} released")
    assert left == [], f"ENIs of the deleted domain remain: {left!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be REFUSED but it succeeded: {result!r}")


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": "api-and-observability"}]}]


def _retry_delete(label: str, fn, budget_s: float = 240) -> None:
    """A delete that may meet DependencyViolation while an ALB's ENIs are still being released."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code.endswith("NotFound"):
                return
            if code not in ("DependencyViolation", "ResourceInUse") or time.monotonic() > deadline:
                raise RuntimeError(f"{label}: {code}: {exc}") from exc
            time.sleep(2)


def _vpc(ctx, tok: str, *, igw: bool = False) -> dict:
    """A fresh VPC with two private subnets in two AZs and one security group, with no NAT.
    With igw=True an internet gateway is attached (still no route)."""
    ec2 = ctx.client("ec2")
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert len(azs) >= 2, f"an ALB needs two AZs, the region offers {azs!r}"
    octet = random.randint(64, 250)
    cidr = f"10.{octet}.0.0/16"
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(f"vpc {vpc}", lambda: ec2.delete_vpc(VpcId=vpc)))
    subnets = []
    for i, az in enumerate(azs[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.{octet}.{128 + 16 * i}.0/20", AvailabilityZone=az,
                                TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_delete(f"subnet {s}", lambda: ec2.delete_subnet(SubnetId=s)))
        subnets.append(sid)
    sg = ec2.create_security_group(GroupName=f"{tok}-alb-sg", Description="sim2real ALB", VpcId=vpc,
                                   TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(f"sg {sg}", lambda: ec2.delete_security_group(GroupId=sg)))
    out = {"vpc": vpc, "cidr": cidr, "octet": octet, "subnets": subnets, "sg": sg, "azs": azs[:2]}
    if igw:
        gw = ec2.create_internet_gateway(TagSpecifications=_tagspec("internet-gateway", tok))
        gw_id = gw["InternetGateway"]["InternetGatewayId"]
        ctx.on_cleanup(lambda: _retry_delete(f"igw {gw_id}",
                                             lambda: ec2.delete_internet_gateway(InternetGatewayId=gw_id)))
        ec2.attach_internet_gateway(InternetGatewayId=gw_id, VpcId=vpc)
        ctx.on_cleanup(lambda: _retry_delete(f"igw attachment {gw_id}", lambda: ec2.detach_internet_gateway(
            InternetGatewayId=gw_id, VpcId=vpc)))
        out["igw"] = gw_id
    return out


def _alb(ctx, name: str, net: dict, scheme: str) -> dict:
    """An application load balancer, its delete AND its ENI release registered at once (LIFO runs
    them before the subnet and security-group deletes registered earlier)."""
    elb = ctx.client("elbv2")
    lb = elb.create_load_balancer(Name=name, Subnets=net["subnets"], SecurityGroups=[net["sg"]],
                                  Scheme=scheme, Type="application",
                                  Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _await_eni_release(ctx, net["vpc"], name))
    ctx.on_cleanup(lambda: _retry_delete(f"alb {name}", lambda: elb.delete_load_balancer(LoadBalancerArn=arn)))
    return lb


def _await_eni_release(ctx, vpc: str, name: str, budget_s: float = 240) -> None:
    """An ALB's ENIs (description `ELB app/<name>/...`) outlive DeleteLoadBalancer by minutes."""
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        enis = ec2.describe_network_interfaces(Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "description", "Values": [f"ELB app/{name}/*"]}])["NetworkInterfaces"]
        if not enis:
            return
        time.sleep(2)
    raise RuntimeError(f"ENIs of ALB {name} in {vpc} not released within {budget_s}s")


def _ip_group(ctx, name: str, vpc: str) -> str:
    """A target group: HTTPS:443, IP targets, HTTPS health check on /."""
    elb = ctx.client("elbv2")
    tg = elb.create_target_group(
        Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip", HealthCheckEnabled=True,
        HealthCheckProtocol="HTTPS", HealthCheckPort="443", HealthCheckPath="/",
        HealthyThresholdCount=2, UnhealthyThresholdCount=5, Matcher={"HttpCode": "200,302"},
        Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_delete(f"target group {name}",
                                         lambda: elb.delete_target_group(TargetGroupArn=arn)))
    return arn


def _targets(ctx, tg: str) -> list:
    return sorted((t["Target"]["Id"], t["Target"]["Port"]) for t in ctx.client("elbv2").describe_target_health(
        TargetGroupArn=tg)["TargetHealthDescriptions"])


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition", ctx=None):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)

_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException")
#: Ceiling for a just-created domain's DeleteDomain to finish (typically ~260 s); never asserted.
_DOMAIN_DELETE_DEADLINE_S = 900


def _base_request(domain: str) -> dict:
    """A domain request minus VPC placement: OpenSearch 2.11, one t3.small node, gp3."""
    return {"DomainName": domain, "EngineVersion": "OpenSearch_2.11",
            "ClusterConfig": {"InstanceType": "t3.small.search", "InstanceCount": 1},
            "EBSOptions": {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
            "NodeToNodeEncryptionOptions": {"Enabled": True},
            "EncryptionAtRestOptions": {"Enabled": True},
            "TagList": [{"Key": "sim2real", "Value": "api-and-observability"}]}


def _create_domain(ctx, request: dict):
    """CreateDomain, retrying throttling and the propagation refusal of a just-created role.
    Returns ("OK", DomainStatus) or (code, message); an accepted create registers its delete at once."""
    from botocore.exceptions import ClientError

    osc = ctx.client("opensearch")
    deadline = time.monotonic() + 180
    while True:
        try:
            status = osc.create_domain(**request)["DomainStatus"]
        except ClientError as exc:
            err = exc.response["Error"]
            code, message = err["Code"], err.get("Message", "")
            retry = code in _THROTTLE_CODES or (
                code == "ValidationException" and "allowed to use the passed role" in message)
            if retry and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return code, message
        name = request["DomainName"]
        ctx.on_cleanup(lambda: _delete_domain_quiet(ctx, name))
        return "OK", status


def _delete_domain_quiet(ctx, domain: str) -> None:
    """The cleanup net: one DeleteDomain call; a not-found counts as done."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("opensearch").delete_domain(DomainName=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"opensearch domain {domain}: {exc}") from exc


def _delete_domain_and_wait(ctx, domain: str) -> str:
    """Delete the domain and poll DescribeDomain until it raises; return that error code."""
    from botocore.exceptions import ClientError

    osc = ctx.client("opensearch")
    osc.delete_domain(DomainName=domain)
    deadline = time.monotonic() + _budget_s(ctx, _DOMAIN_DELETE_DEADLINE_S)
    while True:
        try:
            osc.describe_domain(DomainName=domain)
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"domain {domain} gone after DeleteDomain: the run budget ended first; "
                                   f"not graded")
            return "still-present"
        time.sleep(2)


def _absent(ctx, domain: str) -> str:
    """The code DescribeDomain raises for a domain that must not exist; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = ctx.client("opensearch").describe_domain(DomainName=domain)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
