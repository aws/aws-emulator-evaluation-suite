"""https-listener-round-trips-the-alb-san-certificate-and-tls13-policy."""

from __future__ import annotations

import random
import time

from behavioral_harness import tags

CHECK = "https-listener-round-trips-the-alb-san-certificate-and-tls13-policy"
GROUP = "config-round-trip"
SERVICES = ["acm", "elbv2"]


@tags("axis:happy-path", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """An HTTPS:443 listener round-trips ELBSecurityPolicy-TLS13-1-2-2021-06, the imported cert,
    and forwarding to an IP target group. ACM reports that cert IMPORTED with the ALB's DNS name
    synthesized as a SAN beside the CN -- though the SAN extension never carried it -- and lists the ALB among its users."""
    tok = ctx.unique_name("sim2real-lc-")
    elb, acm = ctx.client("elbv2"), ctx.client("acm")
    net = _vpc(ctx, tok)
    lb = _alb(ctx, tok, net, "internal")
    tg = _ip_group(ctx, tok, net["vpc"])
    cert = _import_cert(ctx, lb["DNSName"])
    made = elb.create_listener(
        LoadBalancerArn=lb["LoadBalancerArn"], Protocol="HTTPS", Port=443,
        SslPolicy="ELBSecurityPolicy-TLS13-1-2-2021-06", Certificates=[{"CertificateArn": cert}],
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])["Listeners"][0]
    larn = made["ListenerArn"]
    ctx.on_cleanup(lambda: _retry_delete(f"listener {larn}", lambda: elb.delete_listener(ListenerArn=larn)))
    ln = elb.describe_listeners(ListenerArns=[larn])["Listeners"][0]
    got = (ln["Port"], ln["Protocol"], ln["SslPolicy"], [c["CertificateArn"] for c in ln["Certificates"]],
           [(a["Type"], a["TargetGroupArn"]) for a in ln["DefaultActions"]])
    assert got == (443, "HTTPS", "ELBSecurityPolicy-TLS13-1-2-2021-06", [cert], [("forward", tg)]), (
        f"the listener reads {got!r}"
    )
    desc = acm.describe_certificate(CertificateArn=cert)["Certificate"]
    # ACM lists the subject CN first among the SANs, then the extension's names.
    assert (desc["Type"], desc["SubjectAlternativeNames"]) == (
            "IMPORTED", ["sim2real-alb.internal", lb["DNSName"]]), (
        f"the certificate reads {desc['Type']!r} with SANs {desc['SubjectAlternativeNames']!r}"
    )
    users = _poll(lambda: acm.describe_certificate(CertificateArn=cert)["Certificate"].get("InUseBy", []),
                  lambda u: lb["LoadBalancerArn"] in u, timeout_s=180,
                  description="ACM listing the ALB among the certificate's users")
    assert users == [lb["LoadBalancerArn"]], f"InUseBy should name exactly the ALB, got {users!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a loud failure if the call SUCCEEDS."""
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
    """A delete that may meet DependencyViolation while an ALB's ENIs are still being released.

    Raises on any other failure, or if the dependency never clears within budget_s.
    """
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
                raise RuntimeError(f"{label}: not deleted: {code}: {exc}") from exc
            time.sleep(10)


def _vpc(ctx, tok: str, *, igw: bool = False) -> dict:
    """A fresh VPC with two subnets in two AZs and one security group -- a
    private tier, with no NAT. With igw=True an internet gateway is attached (still no route)."""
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
    """An ALB's ENIs (description `ELB app/<name>/...`) outlive DeleteLoadBalancer by minutes.

    Raises if they are still attached when budget_s runs out.
    """
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        enis = ec2.describe_network_interfaces(Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "description", "Values": [f"ELB app/{name}/*"]}])["NetworkInterfaces"]
        if not enis:
            return
        time.sleep(10)
    raise AssertionError(f"ENIs of ALB {name} in {vpc} not released within {budget_s}s")


def _ip_group(ctx, name: str, vpc: str) -> str:
    """The target group: HTTPS:443, IP targets, HTTPS health check on /."""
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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)

def _import_cert(ctx, dns_name: str) -> str:
    """A self-signed RSA-2048 leaf whose SAN is dns_name (short CN),
    imported into ACM with its delete registered at once. The key is generated in this process
    moments before import; it is not a credential."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sim2real-alb.internal")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
            .sign(key, hashes.SHA256()))
    acm = ctx.client("acm")
    arn = acm.import_certificate(
        Certificate=cert.public_bytes(serialization.Encoding.PEM),
        PrivateKey=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()),
        Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, arn))
    return arn


def _delete_cert(ctx, arn: str) -> None:
    """Bounded retry while ACM still lists a just-released user of the certificate.

    Raises on any other failure, or if the release never clears within budget.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 240
    while True:
        try:
            ctx.client("acm").delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() >= deadline:
                raise RuntimeError(f"certificate {arn}: not deleted: {code}") from exc
            time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
