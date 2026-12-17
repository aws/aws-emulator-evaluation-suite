"""classic-listener-certificate-arn-of-another-region-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-listener-certificate-arn-of-another-region-rejected"
GROUP = "listener-certificates"
SERVICES = ["acm", "elb"]

_ENI_WAIT_S = 480.0
_IN_USE_WAIT_S = 120.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, expected a refusal: {answer!r}")


def _self_signed(host: str) -> tuple[bytes, bytes]:
    """A disposable self-signed certificate for ``host`` and its key, both PEM."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    begin = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30)
    cert = (
        x509.CertificateBuilder()
        .subject_name(who)
        .issuer_name(who)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(begin)
        .not_valid_after(begin + datetime.timedelta(days=14))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()),
    )


def _until(read, ok, *, budget_s: float, what: str):
    """Re-read until ``ok(value)``; past ``budget_s`` raise with the last value seen."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}: {value!r}")
        time.sleep(2.0)


def _ports(elb, name: str) -> dict[int, str | None]:
    """Each listener port of ``name`` mapped to the certificate it names."""
    lb = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    return {
        d["Listener"]["LoadBalancerPort"]: d["Listener"].get("SSLCertificateId")
        for d in lb["ListenerDescriptions"]
    }


def _remove_certificate(acm, arn: str) -> None:
    """Delete the certificate after ACM shows nothing using it."""
    _until(
        lambda: acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", []),
        lambda users: not users,
        budget_s=_IN_USE_WAIT_S,
        what="InUseBy to empty",
    )
    acm.delete_certificate(CertificateArn=arn)


def _remove_load_balancer(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete the load balancer, then wait for its interfaces to leave the VPC."""
    elb.delete_load_balancer(LoadBalancerName=name)
    flt = [{"Name": "vpc-id", "Values": [vpc_id]},
           {"Name": "description", "Values": [f"ELB {name}"]}]
    _until(
        lambda: ec2.describe_network_interfaces(Filters=flt)["NetworkInterfaces"],
        lambda enis: not enis,
        budget_s=_ENI_WAIT_S,
        what=f"interfaces of {name} to be released",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A classic load balancer refuses an HTTPS listener naming the ARN of its ACM certificate
    moved to another Region with CertificateNotFound, since a certificate exists only in the
    Region it was imported to; the same listener with the local ARN is then accepted.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-overview.html
    """
    acm = ctx.client("acm")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    pem, key = _self_signed(f"{name}.example.com")
    local_arn = acm.import_certificate(Certificate=pem, PrivateKey=key, Tags=tag)["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: _remove_certificate(acm, local_arn), "ResourceNotFoundException"))
    parts = local_arn.split(":")
    assert len(parts) == 6 and parts[2] == "acm" and parts[3] == ctx.region and parts[4] == ctx.account, (
        f"ImportCertificate returned an ARN not in this account and Region: {local_arn!r}"
    )
    # Another Region the account can use; no request is sent there.
    regions = sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])
    others = [r for r in regions if r != ctx.region]
    assert ctx.region in regions and others, f"DescribeRegions listed {regions!r}"
    elsewhere = others[0]
    foreign_arn = ":".join(parts[:3] + [elsewhere] + parts[4:])

    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstanceProtocol": "HTTP",
                    "InstancePort": 80}],
        Subnets=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Scheme="internal",
        Tags=tag,
    )
    ctx.on_cleanup(
        _teardown(lambda: _remove_load_balancer(elb, ec2, name, net.vpc_id), "LoadBalancerNotFound"),
        holds_earlier=True,
    )
    assert _ports(elb, name) == {80: None}, "the new load balancer does not hold exactly its HTTP listener"

    def https(arn: str) -> list[dict]:
        return [{"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP",
                 "InstancePort": 80, "SSLCertificateId": arn}]

    got = _refusal(lambda: elb.create_load_balancer_listeners(
        LoadBalancerName=name, Listeners=https(foreign_arn)))
    assert got == ("CertificateNotFound", f"Server Certificate not found for the key: {foreign_arn}"), (
        f"a listener naming the certificate's ARN in {elsewhere} answered {got!r}"
    )
    assert _ports(elb, name) == {80: None}, "the refused listener was added anyway"
    in_use = acm.describe_certificate(CertificateArn=local_arn)["Certificate"].get("InUseBy", [])
    assert in_use == [], f"after the refusal ACM lists {len(in_use)} user(s) of the certificate"

    elb.create_load_balancer_listeners(LoadBalancerName=name, Listeners=https(local_arn))
    ports = _ports(elb, name)
    assert ports == {80: None, 443: local_arn}, (
        f"after adding the listener with the local ARN the ports read {sorted(ports)!r}"
    )
    lb_arn = f"arn:{parts[1]}:elasticloadbalancing:{ctx.region}:{ctx.account}:loadbalancer/{name}"
    _until(
        lambda: acm.describe_certificate(CertificateArn=local_arn)["Certificate"].get("InUseBy", []),
        lambda users: users == [lb_arn],
        budget_s=_IN_USE_WAIT_S,
        what="ACM to list only the load balancer in InUseBy",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
