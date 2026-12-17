"""classic-listener-swap-to-a-deleted-acm-certificate-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-listener-swap-to-a-deleted-acm-certificate-rejected"
GROUP = "listener-certificates"
SERVICES = ["acm", "elb"]

_NIC_RELEASE_S = 480.0
_ACM_USERS_S = 120.0


def _teardown(undo, *not_found: str):
    """Call ``undo()``, treating only the resource's not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(call) -> tuple[str, str]:
    """``(code, message)`` from the error ``call()`` raises; success is itself a failure."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"AWS accepted a request it should refuse; reply {reply!r}")


def _pem_material(host: str) -> tuple[bytes, bytes]:
    """A fresh RSA-2048 self-signed certificate for ``host`` and its key, PEM-encoded."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    owner = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    stamp = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(owner)
        .issuer_name(owner)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(stamp - datetime.timedelta(minutes=10))
        .not_valid_after(stamp + datetime.timedelta(days=5))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption())


def _settle(read, ready, *, within_s: float, waiting_for: str):
    """Re-read until ``ready(value)`` and return it; fail with the last value after ``within_s``."""
    stop_at = time.monotonic() + within_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > stop_at:
            raise AssertionError(f"no {waiting_for} within {within_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _served(elb, name: str) -> list[str | None]:
    """Certificate ARN of each listener of ``name``, in the order DescribeLoadBalancers gives."""
    lb = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    return [d["Listener"].get("SSLCertificateId") for d in lb["ListenerDescriptions"]]


def _holders(acm, arn: str) -> list[str]:
    return acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", [])


def _lookup(acm, arn: str) -> bool:
    """True while DescribeCertificate still reads ``arn``; False once it answers not-found."""
    try:
        acm.describe_certificate(CertificateArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _remove_cert(acm, arn: str) -> None:
    _settle(lambda: _holders(acm, arn), lambda h: not h, within_s=_ACM_USERS_S,
            waiting_for="release of the certificate")
    acm.delete_certificate(CertificateArn=arn)


def _remove_lb(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete the load balancer, then wait for its network interfaces to be released."""
    elb.delete_load_balancer(LoadBalancerName=name)
    sel = [{"Name": "vpc-id", "Values": [vpc_id]},
           {"Name": "description", "Values": [f"ELB {name}"]}]
    _settle(lambda: ec2.describe_network_interfaces(Filters=sel)["NetworkInterfaces"],
            lambda nics: not nics, within_s=_NIC_RELEASE_S, waiting_for=f"release of {name}'s interfaces")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a certificate is deleted from ACM, a classic listener refuses to switch to its ARN with
    CertificateNotFound and keeps serving its current certificate; a live certificate swaps in.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-update-ssl-cert.html
    """
    acm = ctx.client("acm")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-")
    tagset = [{"Key": "sim2real", "Value": CHECK}]

    arns = {}
    for role in ("current", "deleted", "next"):
        pem, key = _pem_material(f"{role}.{name}.example.com".lower())
        arn = acm.import_certificate(Certificate=pem, PrivateKey=key, Tags=tagset)["CertificateArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _remove_cert(acm, a), "ResourceNotFoundException"))
        segs = arn.split(":")
        assert segs[2:5] == ["acm", ctx.region, ctx.account] and segs[5].startswith("certificate/"), (
            f"ImportCertificate returned an ARN outside this account and Region: {arn!r}"
        )
        arns[role] = arn
    lb_arn = (f"arn:{arns['current'].split(':')[1]}:elasticloadbalancing:{ctx.region}:"
              f"{ctx.account}:loadbalancer/{name}")

    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[{"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP",
                    "InstancePort": 80, "SSLCertificateId": arns["current"]}],
        Subnets=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Scheme="internal",
        Tags=tagset,
    )
    ctx.on_cleanup(_teardown(lambda: _remove_lb(elb, ec2, name, net.vpc_id), "LoadBalancerNotFound"),
                   holds_earlier=True)
    _settle(lambda: _holders(acm, arns["current"]), lambda h: h == [lb_arn], within_s=_ACM_USERS_S,
            waiting_for="ACM listing the load balancer on its first certificate")

    acm.delete_certificate(CertificateArn=arns["deleted"])
    # Deletion is eventually consistent: wait until ACM itself reads the certificate as absent.
    _settle(lambda: _lookup(acm, arns["deleted"]), lambda listed: not listed,
        within_s=_ACM_USERS_S, waiting_for="ACM reading the deleted certificate as absent")
    gone = _denial(lambda: acm.describe_certificate(CertificateArn=arns["deleted"]))
    assert gone == ("ResourceNotFoundException", f"Could not find certificate {arns['deleted']}."), (
        f"reading the deleted certificate answered {gone!r}"
    )

    refused = _denial(lambda: elb.set_load_balancer_listener_ssl_certificate(
        LoadBalancerName=name, LoadBalancerPort=443, SSLCertificateId=arns["deleted"]))
    assert refused == ("CertificateNotFound", f"Server Certificate not found for the key: {arns['deleted']}"), (
        f"switching the listener to the deleted certificate answered {refused!r}"
    )
    assert _served(elb, name) == [arns["current"]], "the refused swap changed the listener's certificate"
    assert _holders(acm, arns["current"]) == [lb_arn], "the refused swap released the current certificate"

    elb.set_load_balancer_listener_ssl_certificate(
        LoadBalancerName=name, LoadBalancerPort=443, SSLCertificateId=arns["next"])
    after = _served(elb, name)
    assert after == [arns["next"]], f"after a swap to a live certificate the listener lists {len(after)} entries, not it"
    _settle(lambda: _holders(acm, arns["next"]), lambda h: h == [lb_arn], within_s=_ACM_USERS_S,
            waiting_for="ACM listing the load balancer on the swapped-in certificate")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
