"""removing-the-classic-https-listener-releases-its-acm-certificate-for-deletion."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "removing-the-classic-https-listener-releases-its-acm-certificate-for-deletion"
GROUP = "listener-certificates"
SERVICES = ["acm", "elb"]

_INTERFACES_S = 480.0
_IN_USE_BY_S = 120.0


def _teardown(undo, *not_found: str):
    """Invoke ``undo()``; a not-found code of the resource itself is the only tolerated error."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_from(call) -> tuple[str, str]:
    """What ``call()`` is refused with, as ``(code, message)``; an accepted call raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded where a refusal was expected: {out!r}")


def _self_issued(host: str) -> tuple[bytes, bytes]:
    """Self-signed PEM certificate for ``host`` with its RSA-2048 key in PKCS#8."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    holder = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    t = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(holder)
        .issuer_name(holder)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(t - datetime.timedelta(minutes=5))
        .not_valid_after(t + datetime.timedelta(days=3))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _wait_for(get, holds, *, bound_s: float, what: str):
    """Poll ``get`` until ``holds(value)``; raise after ``bound_s`` with the last value read."""
    deadline = time.monotonic() + bound_s
    while True:
        value = get()
        if holds(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {bound_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _ports(elb, name: str) -> list[int]:
    lb = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    return sorted(d["Listener"]["LoadBalancerPort"] for d in lb["ListenerDescriptions"])


def _in_use(acm, arn: str) -> list[str]:
    return acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", [])


def _readable(acm, arn: str) -> bool:
    """Whether DescribeCertificate still returns ``arn``; its not-found answer reads as False."""
    try:
        acm.describe_certificate(CertificateArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return False
    return True


def _cert_cleanup(acm, arn: str) -> None:
    _wait_for(lambda: _in_use(acm, arn), lambda u: not u, bound_s=_IN_USE_BY_S,
              what="the certificate having no users")
    acm.delete_certificate(CertificateArn=arn)


def _lb_cleanup(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete the load balancer and wait for every interface it placed in the VPC to go."""
    elb.delete_load_balancer(LoadBalancerName=name)
    match = [{"Name": "vpc-id", "Values": [vpc_id]},
             {"Name": "description", "Values": [f"ELB {name}"]}]
    _wait_for(lambda: ec2.describe_network_interfaces(Filters=match)["NetworkInterfaces"],
              lambda nics: not nics, bound_s=_INTERFACES_S, what=f"{name} releasing its interfaces")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ACM refuses to delete a certificate a classic HTTPS listener uses (ResourceInUseException);
    deleting only that listener drops the load balancer from InUseBy and the delete then succeeds.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-add-or-delete-listeners.html
    Reference: https://docs.aws.amazon.com/acm/latest/userguide/gs-acm-delete.html
    """
    acm = ctx.client("acm")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-")
    tagging = [{"Key": "sim2real", "Value": CHECK}]

    pem, key = _self_issued(f"{name}.example.com".lower())
    arn = acm.import_certificate(Certificate=pem, PrivateKey=key, Tags=tagging)["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: _cert_cleanup(acm, arn), "ResourceNotFoundException"))
    fields = arn.split(":")
    assert fields[2:5] == ["acm", ctx.region, ctx.account] and fields[5].startswith("certificate/"), (
        f"ImportCertificate returned an ARN outside this account and Region: {arn!r}"
    )

    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[
            {"Protocol": "HTTP", "LoadBalancerPort": 80, "InstanceProtocol": "HTTP",
             "InstancePort": 80},
            {"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP",
             "InstancePort": 80, "SSLCertificateId": arn},
        ],
        Subnets=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Scheme="internal",
        Tags=tagging,
    )
    ctx.on_cleanup(_teardown(lambda: _lb_cleanup(elb, ec2, name, net.vpc_id), "LoadBalancerNotFound"),
                   holds_earlier=True)
    lb_arn = f"arn:{fields[1]}:elasticloadbalancing:{ctx.region}:{ctx.account}:loadbalancer/{name}"
    _wait_for(lambda: _in_use(acm, arn), lambda u: u == [lb_arn], bound_s=_IN_USE_BY_S,
              what="ACM listing the load balancer as the certificate's user")

    blocked = _error_from(lambda: acm.delete_certificate(CertificateArn=arn))
    assert blocked == ("ResourceInUseException", f"Certificate {arn} in account {ctx.account} is in use."), (
        f"deleting the certificate while its listener exists answered {blocked!r}"
    )
    assert acm.describe_certificate(CertificateArn=arn)["Certificate"]["Status"] == "ISSUED", (
        "the refused delete changed the certificate's status"
    )

    elb.delete_load_balancer_listeners(LoadBalancerName=name, LoadBalancerPorts=[443])
    assert _ports(elb, name) == [80], "removing the HTTPS listener did not leave only port 80"
    _wait_for(lambda: _in_use(acm, arn), lambda u: u == [], bound_s=_IN_USE_BY_S,
              what="ACM dropping the load balancer from InUseBy")

    acm.delete_certificate(CertificateArn=arn)
    # Deletion is eventually consistent, so the read is repeated until ACM refuses it.
    _wait_for(lambda: _readable(acm, arn), lambda still: not still, bound_s=_IN_USE_BY_S,
              what="ACM reading the certificate as deleted")
    missing = _error_from(lambda: acm.describe_certificate(CertificateArn=arn))
    assert missing == ("ResourceNotFoundException", f"Could not find certificate {arn}."), (
        f"reading the deleted certificate answered {missing!r}"
    )
    assert _ports(elb, name) == [80], "deleting the certificate changed the remaining listeners"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
