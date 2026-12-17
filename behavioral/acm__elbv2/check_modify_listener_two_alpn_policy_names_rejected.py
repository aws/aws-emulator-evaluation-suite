"""modify-listener-two-alpn-policy-names-rejected."""
from __future__ import annotations

import datetime
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "modify-listener-two-alpn-policy-names-rejected"
GROUP = "listener-alpn"
SERVICES = ["acm", "elbv2"]

_SECURITY_POLICY = "ELBSecurityPolicy-TLS13-1-2-2021-06"


def _issue_leaf(hostname):
    """PEM certificate and PKCS8 key of a throwaway RSA-2048 leaf signed by its own key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(private, hashes.SHA256())
    )
    return (
        leaf.public_bytes(serialization.Encoding.PEM),
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def _retry_while(busy, gone, action, what, *, tries=10):
    """Run ``action`` while it fails with ``busy``, backing off from 2 s; ``gone`` means already deleted."""
    pause = 2.0
    for _ in range(tries):
        try:
            action()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{what} was still refused after {tries} attempts")


def _remove_load_balancer(elb, arn):
    """Delete the load balancer and read until DescribeLoadBalancers no longer finds it."""
    try:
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
        time.sleep(2)
    raise AssertionError("the load balancer was still listed 300 s after its delete")


def _refusal(call):
    """(code, message) of the refused ``call``; an accepted call raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _policy(elb, arn):
    """The AlpnPolicy DescribeListeners reports for listener ``arn``, None when it has none."""
    return elb.describe_listeners(ListenerArns=[arn])["Listeners"][0].get("AlpnPolicy")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyListener refuses two ALPN policy names on a live TLS listener and leaves its policy as
    it was; the same modify with one name moves it.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-listeners.html#alpn-policies
    """
    ec2 = ctx.client("ec2")
    acm = ctx.client("acm")
    elb = ctx.client("elbv2")
    label = ctx.unique_name("sim2real-alpn-")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marker + [{"Key": "Name", "Value": label}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _retry_while(
        "DependencyViolation", "InvalidVpcID.NotFound", lambda: ec2.delete_vpc(VpcId=v), "DeleteVpc"))

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _retry_while(
        "DependencyViolation", "InvalidSubnetID.NotFound", lambda: ec2.delete_subnet(SubnetId=s), "DeleteSubnet"))

    cert_pem, key_pem = _issue_leaf(f"{label}.example.com")
    cert_arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem, Tags=marker)[
        "CertificateArn"]
    ctx.on_cleanup(lambda c=cert_arn: _retry_while(
        "ResourceInUseException", "ResourceNotFoundException", lambda: acm.delete_certificate(CertificateArn=c),
        "DeleteCertificate"))

    tg_arn = elb.create_target_group(
        Name=label[:32], Protocol="TCP", Port=443, VpcId=vpc_id, TargetType="ip", Tags=marker,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda t=tg_arn: _retry_while(
        "ResourceInUse", "TargetGroupNotFound", lambda: elb.delete_target_group(TargetGroupArn=t), "DeleteTargetGroup"))

    lb_arn = elb.create_load_balancer(
        Name=label[:32], Type="network", Scheme="internal", Subnets=[subnet_id], Tags=marker,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=lb_arn: _remove_load_balancer(elb, a))

    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="TLS", Port=443, SslPolicy=_SECURITY_POLICY,
        Certificates=[{"CertificateArn": cert_arn}], AlpnPolicy=["HTTP2Optional"], Tags=marker,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda a=listener_arn: _retry_while(
        None, "ListenerNotFound", lambda: elb.delete_listener(ListenerArn=a), "DeleteListener"))
    before = _policy(elb, listener_arn)
    assert before == ["HTTP2Optional"], f"the new listener reads AlpnPolicy {before!r}"

    refused = _refusal(lambda: elb.modify_listener(
        ListenerArn=listener_arn, AlpnPolicy=["HTTP2Only", "HTTP1Only"]))
    assert refused == (
        "ValidationError", "Up to '1' ALPN policy can be specified, but '2' were specified"), (
        f"ModifyListener with two ALPN policy names answered {refused!r}")
    kept = _policy(elb, listener_arn)
    assert kept == ["HTTP2Optional"], (
        f"after the refused ModifyListener the listener reads AlpnPolicy {kept!r}, "
        "expected ['HTTP2Optional'] unchanged")

    elb.modify_listener(ListenerArn=listener_arn, AlpnPolicy=["HTTP2Only"])
    moved = _policy(elb, listener_arn)
    assert moved == ["HTTP2Only"], (
        f"ModifyListener with the one name 'HTTP2Only' left AlpnPolicy {moved!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
