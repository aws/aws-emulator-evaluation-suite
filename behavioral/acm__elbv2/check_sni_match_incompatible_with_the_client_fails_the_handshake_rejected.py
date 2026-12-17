"""sni-match-incompatible-with-the-client-fails-the-handshake-rejected."""
from __future__ import annotations

import datetime
import socket
import ssl
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "sni-match-incompatible-with-the-client-fails-the-handshake-rejected"
GROUP = "sni"
SERVICES = ["acm", "elbv2"]

_RUN_BUDGET_S = 900
_POLICY = "ELBSecurityPolicy-TLS13-1-2-2021-06"
_RSA_ONLY = "ECDHE-RSA-AES128-GCM-SHA256"
_ECDSA_ONLY = "ECDHE-ECDSA-AES128-GCM-SHA256"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_busy(undo, busy: str, *gone: str, attempts: int = 10) -> None:
    """Run ``undo`` until it stops answering ``busy``, backing off; ``gone`` codes mean done."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code != busy or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 20.0)


def _wait_for(ctx, read, ok, what: str, interval_s: float = 2.0):
    """Poll ``read()`` until ``ok`` holds, within the check's remaining time; raise with the last."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(_RUN_BUDGET_S, (left - 60) if left else _RUN_BUDGET_S)
    last = None
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last observed {last!r}")
        time.sleep(interval_s)


def _self_signed(host: str, key_kind: str):
    """A one-host certificate with a fresh key of ``key_kind`` ('RSA' or 'ECDSA'), its key, serial."""
    if key_kind == "RSA":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem, cert.serial_number


def _import_certificate(ctx, acm, host: str, key_kind: str):
    """Import a fresh self-signed certificate into ACM; returns its ARN and serial number."""
    cert_pem, key_pem, serial = _self_signed(host, key_kind)
    arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem, Tags=_TAGS)[
        "CertificateArn"
    ]
    # A certificate stays in use for a while after its load balancer is deleted.
    ctx.on_cleanup(
        lambda a=arn: _retry_busy(
            lambda: acm.delete_certificate(CertificateArn=a),
            "ResourceInUseException",
            "ResourceNotFoundException",
        )
    )
    return arn, serial


def _https_load_balancer(ctx, default_arn: str):
    """An internet-facing ALB admitting only the runner on 443, with an HTTPS listener."""
    ec2, elb = ctx.client("ec2"), ctx.client("elbv2")
    net = ctx.network()
    assert len(net.subnet_ids) >= 2, f"the network offers {len(net.subnet_ids)} subnet(s), need 2"
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-sni-sg-"),
        Description="sim2real HTTPS from the runner",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _retry_busy(
            lambda: ec2.delete_security_group(GroupId=sg),
            "DependencyViolation",
            "InvalidGroup.NotFound",
        )
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
            "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()],
        }],
    )
    lb = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-sni-"),
        Subnets=net.subnet_ids[:2],
        SecurityGroups=[sg],
        Scheme="internet-facing",
        Type="application",
        Tags=_TAGS,
    )["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]

    def _delete_lb() -> None:
        elb.delete_load_balancer(LoadBalancerArn=lb_arn)
        elb.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
        )

    ctx.on_cleanup(_teardown(_delete_lb, "LoadBalancerNotFound"), holds_earlier=True)
    _wait_for(
        ctx,
        lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"],
        lambda s: s["Code"] == "active",
        "the load balancer to become active",
        interval_s=2.0,
    )
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn,
        Protocol="HTTPS",
        Port=443,
        SslPolicy=_POLICY,
        Certificates=[{"CertificateArn": default_arn}],
        DefaultActions=[{
            "Type": "fixed-response",
            "FixedResponseConfig": {"StatusCode": "200", "ContentType": "text/plain",
                                    "MessageBody": "sni"},
        }],
        Tags=_TAGS,
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener),
                             "ListenerNotFound"))
    return lb["DNSName"], listener


def _presented(ctx, dns: str, sni: str, ciphers: str):
    """``(serial, key kind)`` of the certificate one TLS 1.2 handshake for ``sni`` is shown."""
    host, port = ctx.endpoint_host(dns, 443)
    # tls-subject: the served certificate is the subject, so the client accepts any and reads it.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.maximum_version = ssl.TLSVersion.TLSv1_2
    tls.set_ciphers(ciphers)
    with socket.create_connection((host, port), timeout=10) as raw:
        with tls.wrap_socket(raw, server_hostname=sni) as conn:
            der = conn.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    kind = "ECDSA" if isinstance(cert.public_key(), ec.EllipticCurvePublicKey) else "RSA"
    return cert.serial_number, kind


def _settled(ctx, dns: str, sni: str, ciphers: str, want, what: str):
    """Poll handshakes until the outcome ``want`` repeats on three consecutive connections."""
    streak = []

    def read():
        try:
            got = ("presented", *_presented(ctx, dns, sni, ciphers))
        except ssl.SSLError as exc:
            got = ("refused", type(exc).__name__, exc.reason)
        except OSError as exc:
            # DNS for a new load balancer and its nodes come up gradually.
            got = ("unreachable", f"{type(exc).__name__}: {exc}")
        streak.append(got)
        return streak[-3:]

    return _wait_for(ctx, read, lambda s: s == [want] * 3, what)[-1]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """When SNI matches only certificates the client cannot use, the ALB fails the handshake rather
    than fall back to a default certificate the client could use; a compatible match then serves.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/https-listener-certificates.html
    """
    acm, elb = ctx.client("acm"), ctx.client("elbv2")
    label = ctx.unique_name("")
    host = f"app-{label}.example.com"
    default_host = f"default-{label}.example.com"
    unmatched = f"other-{label}.example.com"

    default_arn, default_serial = _import_certificate(ctx, acm, default_host, "RSA")
    ecdsa_arn, ecdsa_serial = _import_certificate(ctx, acm, host, "ECDSA")
    rsa_arn, rsa_serial = _import_certificate(ctx, acm, host, "RSA")

    dns, listener = _https_load_balancer(ctx, default_arn)
    elb.add_listener_certificates(ListenerArn=listener,
                                  Certificates=[{"CertificateArn": ecdsa_arn}])
    ctx.on_cleanup(_teardown(
        lambda: elb.remove_listener_certificates(
            ListenerArn=listener, Certificates=[{"CertificateArn": ecdsa_arn}]),
        "ListenerNotFound", "CertificateNotFound",
    ))

    # Controls: the ECDSA match serves an ECDSA client, and an RSA client reaches the RSA default.
    got = _settled(ctx, dns, host, _ECDSA_ONLY, ("presented", ecdsa_serial, "ECDSA"),
                   f"SNI {host!r} to present its ECDSA certificate to an ECDSA client")
    assert got == ("presented", ecdsa_serial, "ECDSA"), (
        f"an ECDSA client for the listed host got {got!r}, expected its ECDSA certificate"
    )
    got = _settled(ctx, dns, unmatched, _RSA_ONLY, ("presented", default_serial, "RSA"),
                   f"an RSA client for {unmatched!r} to get the RSA default")
    assert got == ("presented", default_serial, "RSA"), (
        f"an RSA client for an unmatched name got {got!r}, expected the RSA default certificate"
    )

    # The load balancer ends the handshake with a TLS close alert and presents no certificate.
    refused = ("refused", "SSLZeroReturnError", None)
    got = _settled(ctx, dns, host, _RSA_ONLY, refused,
                   f"an RSA-only client for {host!r} to be refused the handshake")
    assert got == refused, (
        f"an RSA-only client whose SNI matches only an ECDSA certificate got {got!r}, expected a "
        f"handshake failure and never the RSA default {default_serial!r}"
    )

    elb.add_listener_certificates(ListenerArn=listener, Certificates=[{"CertificateArn": rsa_arn}])
    ctx.on_cleanup(_teardown(
        lambda: elb.remove_listener_certificates(
            ListenerArn=listener, Certificates=[{"CertificateArn": rsa_arn}]),
        "ListenerNotFound", "CertificateNotFound",
    ))
    got = _settled(ctx, dns, host, _RSA_ONLY, ("presented", rsa_serial, "RSA"),
                   f"the RSA-only client for {host!r} to get the newly listed RSA match")
    assert got == ("presented", rsa_serial, "RSA"), (
        f"once an RSA certificate for the host is listed, the RSA-only client got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
