"""internet-gateway-detach-from-a-vpc-serving-an-internet-facing-alb-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "internet-gateway-detach-from-a-vpc-serving-an-internet-facing-alb-rejected"
GROUP = "scheme-placement-rejected"
SERVICES = ["ec2", "elbv2"]

#: Teardown waits on dependents releasing: the ALB's ENIs (and their public addresses) outlive
#: DeleteLoadBalancer by minutes.
_TEARDOWN_DEADLINE_S = 480
_VPC_CIDR = "10.0.0.0/16"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While an internet-facing ALB holds public addresses in the VPC, DetachInternetGateway is
    refused DependencyViolation and the gateway stays attached; once the ALB is deleted and its
    addresses released, the identical detach succeeds."""
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-nb-")
    net = _isolated_network(ctx, tok)
    vpc = net["vpc"]
    sg = _alb_sg(ctx, tok, vpc)
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tagspec("internet-gateway", tok))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), f"igw {igw}"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _detach_if_attached(ctx, igw, vpc))
    lb = _alb(ctx, tok, net["subnets"], sg, "internet-facing")  # positive control: IGW is usable
    assert lb["Scheme"] == "internet-facing", f"the ALB reads {lb['Scheme']!r}"
    lb = _wait_active(ctx, lb["LoadBalancerArn"])
    assert lb["State"]["Code"] == "active", f"the ALB reads {lb['State']!r}"

    def detach():
        return ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

    want = ("DependencyViolation",
            f"Network {vpc} has some mapped public address(es). Please unmap those public "
            f"address(es) before detaching the gateway.")
    got = _error(detach)
    assert got == want, f"detaching under a live internet-facing ALB was answered {got!r}, expected {want!r}"
    assert _attachments(ctx, igw) == [(vpc, "available")], (
        f"the refused detach changed the attachment: {_attachments(ctx, igw)!r}")

    elb.delete_load_balancer(LoadBalancerArn=lb["LoadBalancerArn"])
    _until_detached(detach, want)
    assert _attachments(ctx, igw) == [], f"the gateway is still attached: {_attachments(ctx, igw)!r}"


def _wait_active(ctx, arn: str, timeout_s: float = 180) -> dict:
    """Poll describe_load_balancers until the ALB reaches its terminal "active" state."""
    elb = ctx.client("elbv2")
    deadline = time.monotonic() + timeout_s
    while True:
        lb = elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]
        code = lb["State"]["Code"]
        if code == "active":
            return lb
        if code not in ("provisioning", "active_impaired") or time.monotonic() >= deadline:
            raise AssertionError(f"the ALB never reached active: {lb['State']!r}")
        time.sleep(5)


def _attachments(ctx, igw: str) -> list[tuple[str, str]]:
    """(VPC, state) of every attachment DescribeInternetGateways reports for the gateway."""
    gw = ctx.client("ec2").describe_internet_gateways(InternetGatewayIds=[igw])["InternetGateways"][0]
    return [(a["VpcId"], a["State"]) for a in gw.get("Attachments", [])]


def _until_detached(detach, refusal: tuple[str, str], timeout_s: float = _TEARDOWN_DEADLINE_S) -> None:
    """Retry the detach while the deleted ALB's addresses are still mapped; any other answer raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            detach()
            return
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if got != refusal or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _detach_if_attached(ctx, igw: str, vpc: str) -> None:
    """Teardown detach; a gateway the body already detached is clean."""
    if not _attachments(ctx, igw):
        return
    _retry_teardown(lambda: ctx.client("ec2").detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                    f"igw {igw} detach")


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a dependent is still releasing (an ALB ENI).

    A failure raises; a NotFound is success because the resource is already gone.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5)


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call, so a leaked EC2 resource stays identifiable by its tag."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "api-and-observability"}]}]


def _azs(ctx, n: int = 2) -> list[str]:
    """n available, plain availability zones (an ALB needs two)."""
    zones = sorted(z["ZoneName"] for z in ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region offers {zones!r}, the check needs {n} zones"
    return zones[:n]


def _isolated_network(ctx, tok: str, *, cidr: str = _VPC_CIDR, n: int = 2) -> dict:
    """The stack's VPC: one /24 isolated subnet per zone, no IGW, no NAT, no endpoint."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    base = cidr.split(".")
    subnets = []
    for i, az in enumerate(_azs(ctx, n)):
        sub = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"{base[0]}.{base[1]}.{i}.0/24", AvailabilityZone=az,
            TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sub: _retry_teardown(lambda: ec2.delete_subnet(SubnetId=s),
                                                     f"subnet {s}"))
        subnets.append(sub)
    return {"vpc": vpc, "subnets": subnets}


def _alb_sg(ctx, tok: str, vpc: str) -> str:
    """The ALB's security group; no ingress is needed, nothing connects to it."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=f"{tok}-alb",
                                   Description="Security group for Application Load Balancer",
                                   VpcId=vpc,
                                   TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                           f"security group {sg}"))
    return sg


def _alb(ctx, name: str, subnets: list[str], sg: str, scheme: str) -> dict:
    """An application load balancer in the given subnets, deleted on cleanup."""
    elb = ctx.client("elbv2")
    lb = elb.create_load_balancer(Name=name, Subnets=subnets, SecurityGroups=[sg],
                                  Scheme=scheme, Type="application",
                                  Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_load_balancer(LoadBalancerArn=arn),
                                           f"load balancer {arn}", codes=()))
    return lb


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
