"""classic-https-listener-without-a-policy-gets-the-default-security-policy."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-https-listener-without-a-policy-gets-the-default-security-policy"
GROUP = "listener-certificates"
SERVICES = ["acm", "elb"]

_DEFAULT_POLICY = "ELBSecurityPolicy-2016-08"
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


def _pem_pair(host: str) -> tuple[bytes, bytes]:
    """A throwaway self-signed server certificate for ``host`` and its unencrypted key, as PEM."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    body = cert.public_bytes(serialization.Encoding.PEM)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return body, private


def _wait(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _drop_certificate(acm, arn: str) -> None:
    """Delete an imported certificate once no load balancer still lists it as a user."""
    _wait(
        lambda: acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", []),
        lambda users: not users,
        budget_s=_IN_USE_WAIT_S,
        what="the certificate's InUseBy emptying",
    )
    acm.delete_certificate(CertificateArn=arn)


def _drop_load_balancer(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete a classic load balancer and wait until its network interfaces are released."""
    elb.delete_load_balancer(LoadBalancerName=name)
    filters = [
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "description", "Values": [f"ELB {name}"]},
    ]
    _wait(
        lambda: [n["NetworkInterfaceId"] for n in
                 ec2.describe_network_interfaces(Filters=filters)["NetworkInterfaces"]],
        lambda enis: not enis,
        budget_s=_ENI_WAIT_S,
        what=f"the network interfaces of load balancer {name} being released",
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A classic HTTPS listener created with an ACM certificate and no policy carries the
    default security policy, while its plain HTTP listener carries none, and ACM lists the
    load balancer as a user of the certificate.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-create-https-ssl-load-balancer.html
    """
    acm = ctx.client("acm")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    body, private = _pem_pair(f"{name}.example.com")
    cert_arn = acm.import_certificate(Certificate=body, PrivateKey=private, Tags=marker)[
        "CertificateArn"
    ]
    ctx.on_cleanup(_teardown(lambda: _drop_certificate(acm, cert_arn), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}",
        cert_arn,
    ), f"ImportCertificate returned an ARN of an unexpected form: {cert_arn!r}"

    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[
            {"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP",
             "InstancePort": 80, "SSLCertificateId": cert_arn},
            {"Protocol": "HTTP", "LoadBalancerPort": 80, "InstanceProtocol": "HTTP",
             "InstancePort": 80},
        ],
        Subnets=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Scheme="internal",
        Tags=marker,
    )
    ctx.on_cleanup(
        _teardown(lambda: _drop_load_balancer(elb, ec2, name, net.vpc_id), "LoadBalancerNotFound"),
        holds_earlier=True,
    )

    lb = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    by_port = {d["Listener"]["LoadBalancerPort"]: d for d in lb["ListenerDescriptions"]}
    assert sorted(by_port) == [80, 443], f"listener ports read back as {sorted(by_port)!r}"
    https = by_port[443]
    assert https["Listener"].get("SSLCertificateId") == cert_arn, (
        f"the HTTPS listener names certificate {https['Listener'].get('SSLCertificateId')!r}, "
        "not the imported one"
    )
    assert https["PolicyNames"] == [_DEFAULT_POLICY], (
        f"the HTTPS listener created without a policy carries {https['PolicyNames']!r}, "
        f"expected [{_DEFAULT_POLICY!r}]"
    )
    assert by_port[80]["PolicyNames"] == [], (
        f"the plain HTTP listener carries policies {by_port[80]['PolicyNames']!r}, expected none"
    )

    policies = elb.describe_load_balancer_policies(
        LoadBalancerName=name, PolicyNames=[_DEFAULT_POLICY]
    )["PolicyDescriptions"]
    assert [p["PolicyTypeName"] for p in policies] == ["SSLNegotiationPolicyType"], (
        f"the attached default policy reads back with types {[p['PolicyTypeName'] for p in policies]!r}"
    )
    attrs = {a["AttributeName"]: a["AttributeValue"] for a in policies[0]["PolicyAttributeDescriptions"]}
    assert attrs.get("Reference-Security-Policy") == _DEFAULT_POLICY, (
        f"the attached policy references {attrs.get('Reference-Security-Policy')!r}"
    )

    lb_arn_re = (
        rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}"
        rf":loadbalancer/{re.escape(name)}"
    )
    users = _wait(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda found: any(re.fullmatch(lb_arn_re, u) for u in found),
        budget_s=_IN_USE_WAIT_S,
        what="ACM listing the load balancer in InUseBy",
    )
    assert len(users) == 1, f"InUseBy lists {len(users)} users, expected only the load balancer"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
