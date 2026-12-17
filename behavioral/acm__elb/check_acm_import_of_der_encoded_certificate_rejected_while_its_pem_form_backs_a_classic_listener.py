"""acm-import-of-der-encoded-certificate-rejected-while-its-pem-form-backs-a-classic-listener."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acm-import-of-der-encoded-certificate-rejected-while-its-pem-form-backs-a-classic-listener"
GROUP = "listener-certificates"
SERVICES = ["acm", "elb"]

_RELEASE_S = 480.0
_USERS_S = 120.0


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """The ``(code, message)`` AWS refuses ``call()`` with; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, it returned {reply!r}")


def _keypair_and_cert(host: str):
    """An RSA-2048 key and a one-week self-signed certificate naming ``host``."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=45))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _repeat_until(fetch, accept, *, limit_s: float, label: str):
    """Fetch until ``accept`` holds for the value; past ``limit_s`` fail with the last value."""
    end = time.monotonic() + limit_s
    while True:
        seen = fetch()
        if accept(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{label}: still {seen!r} after {limit_s:.0f}s")
        time.sleep(2.0)


def _arns_for_domain(acm, domain: str) -> list[str]:
    """Every certificate ARN in the Region whose primary domain is ``domain``, across all pages."""
    found = []
    for page in acm.get_paginator("list_certificates").paginate():
        found += [s["CertificateArn"] for s in page["CertificateSummaryList"]
                  if s.get("DomainName") == domain]
    return found


def _users_of(acm, arn: str) -> list[str]:
    return acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", [])


def _delete_unused_certificate(acm, arn: str) -> None:
    _repeat_until(lambda: _users_of(acm, arn), lambda u: not u, limit_s=_USERS_S,
                  label="certificate users before delete")
    acm.delete_certificate(CertificateArn=arn)


def _delete_classic_lb(elb, ec2, name: str, vpc_id: str) -> None:
    """Remove the load balancer and wait until the VPC holds none of its interfaces."""
    elb.delete_load_balancer(LoadBalancerName=name)
    query = [{"Name": "vpc-id", "Values": [vpc_id]},
             {"Name": "description", "Values": [f"ELB {name}"]}]
    _repeat_until(lambda: ec2.describe_network_interfaces(Filters=query)["NetworkInterfaces"],
                  lambda left: not left, limit_s=_RELEASE_S, label=f"interfaces of {name}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ACM refuses a certificate sent DER-encoded and stores nothing, while the same certificate and
    key sent PEM-encoded import and back a classic load balancer's HTTPS listener.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/import-certificate-format.html
    Reference: https://docs.aws.amazon.com/acm/latest/userguide/troubleshoot-import.html
    """
    from cryptography.hazmat.primitives import serialization

    acm = ctx.client("acm")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    lb_name = ctx.unique_name("sim2real-xsvc-")
    domain = f"{lb_name}.example.com".lower()
    marker = [{"Key": "sim2real", "Value": CHECK}]

    key, cert = _keypair_and_cert(domain)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    # Only the certificate's encoding differs from the accepted request below.
    got = _refused(lambda: acm.import_certificate(Certificate=cert_der, PrivateKey=key_pem,
                                                  Tags=marker))
    assert got == ("ValidationException", "The certificate field contains more than one certificate. You can specify only one certificate in this field."), (
        f"importing the certificate DER-encoded answered {got!r}"
    )
    assert _arns_for_domain(acm, domain) == [], "the refused DER import left a certificate behind"

    arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem, Tags=marker)[
        "CertificateArn"
    ]
    ctx.on_cleanup(_teardown(lambda: _delete_unused_certificate(acm, arn),
                             "ResourceNotFoundException"))
    bits = arn.split(":")
    assert bits[2:5] == ["acm", ctx.region, ctx.account] and bits[5].startswith("certificate/"), (
        f"the PEM import returned an ARN outside this account and Region: {arn!r}"
    )
    listed = _repeat_until(lambda: _arns_for_domain(acm, domain), lambda a: a == [arn],
                           limit_s=_USERS_S, label="ListCertificates showing the PEM import")
    assert listed == [arn], f"ListCertificates shows {len(listed)} certificates for the domain"
    stored = acm.get_certificate(CertificateArn=arn)["Certificate"]
    assert stored.strip() == cert_pem.decode().strip(), "ACM serves a certificate body other than the one imported"

    elb.create_load_balancer(
        LoadBalancerName=lb_name,
        Listeners=[{"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP",
                    "InstancePort": 8080, "SSLCertificateId": arn}],
        Subnets=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Scheme="internal",
        Tags=marker,
    )
    ctx.on_cleanup(
        _teardown(lambda: _delete_classic_lb(elb, ec2, lb_name, net.vpc_id), "LoadBalancerNotFound"),
        holds_earlier=True,
    )
    described = elb.describe_load_balancers(LoadBalancerNames=[lb_name])["LoadBalancerDescriptions"]
    held = [(d["Listener"]["LoadBalancerPort"], d["Listener"].get("SSLCertificateId"))
            for d in described[0]["ListenerDescriptions"]]
    assert held == [(443, arn)], f"the HTTPS listener reads back as {len(held)} entries, not port 443 with the PEM import"

    lb_arn = f"arn:{bits[1]}:elasticloadbalancing:{ctx.region}:{ctx.account}:loadbalancer/{lb_name}"
    _repeat_until(lambda: _users_of(acm, arn), lambda u: u == [lb_arn], limit_s=_USERS_S,
                  label="ACM listing the load balancer as the certificate's only user")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
