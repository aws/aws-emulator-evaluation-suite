"""classic-listener-switch-to-an-rsa-4096-acm-certificate-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-listener-switch-to-an-rsa-4096-acm-certificate-rejected"
GROUP = "listener-certificates"
SERVICES = ["acm", "elb"]

_ENI_DRAIN_S = 480.0
_ACM_LINK_S = 120.0


def _teardown(undo, *not_found: str):
    """Teardown that runs ``undo()`` and swallows only the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _no(call) -> tuple[str, str]:
    """The refusal of ``call()`` as ``(code, message)``; if AWS accepts it the check fails."""
    try:
        response = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected AWS to refuse the call, got {response!r}")


def _cert_for(host: str, bits: int) -> tuple[bytes, bytes]:
    """PEM certificate and key for ``host`` with an RSA modulus of ``bits`` bits, self-signed."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    at = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(dn)
        .issuer_name(dn)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(at - datetime.timedelta(minutes=15))
        .not_valid_after(at + datetime.timedelta(days=4))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption())


def _poll(fn, until, *, cap_s: float, goal: str):
    """Repeat ``fn()`` until ``until(value)``; after ``cap_s`` raise with the last value."""
    give_up = time.monotonic() + cap_s
    while True:
        value = fn()
        if until(value):
            return value
        if time.monotonic() > give_up:
            raise AssertionError(f"{goal} not seen in {cap_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _listener_cert(elb, name: str) -> dict[int, str | None]:
    lb = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    return {d["Listener"]["LoadBalancerPort"]: d["Listener"].get("SSLCertificateId")
            for d in lb["ListenerDescriptions"]}


def _users(acm, arn: str) -> list[str]:
    return acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", [])


def _forget_cert(acm, arn: str) -> None:
    _poll(lambda: _users(acm, arn), lambda u: not u, cap_s=_ACM_LINK_S, goal="no certificate users")
    acm.delete_certificate(CertificateArn=arn)


def _forget_lb(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete the load balancer; return once none of its interfaces remain in the VPC."""
    elb.delete_load_balancer(LoadBalancerName=name)
    f = [{"Name": "vpc-id", "Values": [vpc_id]},
         {"Name": "description", "Values": [f"ELB {name}"]}]
    _poll(lambda: ec2.describe_network_interfaces(Filters=f)["NetworkInterfaces"],
          lambda nics: not nics, cap_s=_ENI_DRAIN_S, goal=f"{name} interfaces removed")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A classic HTTPS listener refuses a switch to an RSA-4096 certificate ACM holds with
    CertificateNotFound and keeps its certificate, while a switch to another RSA-2048 one succeeds.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-update-ssl-cert.html
    """
    acm = ctx.client("acm")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-")
    tagged = [{"Key": "sim2real", "Value": CHECK}]

    held = {}
    for slot, bits in (("first", 2048), ("large", 4096), ("second", 2048)):
        pem, key = _cert_for(f"{slot}.{name}.example.com".lower(), bits)
        arn = acm.import_certificate(Certificate=pem, PrivateKey=key, Tags=tagged)["CertificateArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _forget_cert(acm, a), "ResourceNotFoundException"))
        part = arn.split(":")
        assert part[2:5] == ["acm", ctx.region, ctx.account] and part[5].startswith("certificate/"), (
            f"ImportCertificate returned an ARN outside this account and Region: {arn!r}"
        )
        held[slot] = arn
    kinds = {s: acm.describe_certificate(CertificateArn=a)["Certificate"]["KeyAlgorithm"]
             for s, a in held.items()}
    assert kinds == {"first": "RSA-2048", "large": "RSA-4096", "second": "RSA-2048"}, (
        f"ACM reads the key algorithms as {kinds!r}"
    )

    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[{"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP",
                    "InstancePort": 80, "SSLCertificateId": held["first"]}],
        Subnets=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Scheme="internal",
        Tags=tagged,
    )
    ctx.on_cleanup(_teardown(lambda: _forget_lb(elb, ec2, name, net.vpc_id), "LoadBalancerNotFound"),
                   holds_earlier=True)
    lb_arn = f"arn:{held['first'].split(':')[1]}:elasticloadbalancing:{ctx.region}:{ctx.account}:loadbalancer/{name}"
    _poll(lambda: _users(acm, held["first"]), lambda u: u == [lb_arn], cap_s=_ACM_LINK_S,
          goal="ACM listing the load balancer on the first certificate")

    said = _no(lambda: elb.set_load_balancer_listener_ssl_certificate(
        LoadBalancerName=name, LoadBalancerPort=443, SSLCertificateId=held["large"]))
    assert said == ("CertificateNotFound", f"Server Certificate not found for the key: {held['large']}"), (
        f"switching the listener to the RSA-4096 certificate answered {said!r}"
    )
    assert _listener_cert(elb, name) == {443: held["first"]}, "the refused switch changed the listener"
    assert _users(acm, held["large"]) == [], "ACM lists a user of the refused RSA-4096 certificate"

    elb.set_load_balancer_listener_ssl_certificate(
        LoadBalancerName=name, LoadBalancerPort=443, SSLCertificateId=held["second"])
    assert _listener_cert(elb, name) == {443: held["second"]}, (
        "the switch to the second RSA-2048 certificate did not take"
    )
    _poll(lambda: _users(acm, held["second"]), lambda u: u == [lb_arn], cap_s=_ACM_LINK_S,
          goal="ACM listing the load balancer on the second RSA-2048 certificate")
    assert _users(acm, held["large"]) == [], "the RSA-4096 certificate gained a user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
