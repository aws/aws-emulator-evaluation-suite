"""https-listener-omitted-sslpolicy-gets-default-security-policy."""
from __future__ import annotations

import datetime
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "https-listener-omitted-sslpolicy-gets-default-security-policy"
GROUP = "listener-defaults"
SERVICES = ["acm", "elbv2"]

_DEFAULT_SSL_POLICY = "ELBSecurityPolicy-2016-08"


def _self_signed_certificate(common_name):
    """A fresh RSA-2048 self-signed leaf; the key is generated here and never written to disk."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _delete_certificate_when_unused(acm, cert_arn, *, attempts=24, delay_s=5.0):
    """Delete the certificate, retrying while a listener still references it."""
    for _ in range(attempts):
        try:
            acm.delete_certificate(CertificateArn=cert_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException":
                raise
            time.sleep(delay_s)
    raise AssertionError(
        f"certificate {cert_arn} still in use after {attempts * delay_s:.0f}s, not deleted"
    )


def _delete_load_balancer_and_wait(elb, lb_arn, *, attempts=36, delay_s=10.0):
    """Delete the load balancer and poll until it is gone, so its ACM reference drops too."""
    elb.delete_load_balancer(LoadBalancerArn=lb_arn)
    for _ in range(attempts):
        try:
            elb.describe_load_balancers(LoadBalancerArns=[lb_arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        time.sleep(delay_s)
    raise AssertionError(f"load balancer {lb_arn} still present {attempts * delay_s:.0f}s after delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An HTTPS listener created with no SslPolicy gets ELBSecurityPolicy-2016-08, reported by
    both CreateListener and a later, independent DescribeListeners.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
    """
    acm = ctx.client("acm")
    elb = ctx.client("elbv2")

    uid = ctx.unique_name("sim2real-behav-elbv2-sslpolicy-")
    host = f"{uid}.example.com"

    cert_pem, key_pem = _self_signed_certificate(host)
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate_when_unused(acm, cert_arn))

    network = ctx.network()
    lb_name = ctx.unique_name("sim2real-behav-elbv2-sslpolicy-")[:32].rstrip("-")
    lb_arn = elb.create_load_balancer(
        Name=lb_name,
        Subnets=network.subnet_ids[:2],
        SecurityGroups=[network.security_group_id],
        Scheme="internal",
        Type="application",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_load_balancer_and_wait(elb, lb_arn))

    created = elb.create_listener(
        LoadBalancerArn=lb_arn,
        Protocol="HTTPS",
        Port=443,
        Certificates=[{"CertificateArn": cert_arn}],
        DefaultActions=[{
            "Type": "fixed-response",
            "FixedResponseConfig": {
                "StatusCode": "200", "ContentType": "text/plain", "MessageBody": "ok",
            },
        }],
    )["Listeners"][0]
    listener_arn = created["ListenerArn"]
    ctx.on_cleanup(lambda: elb.delete_listener(ListenerArn=listener_arn))

    assert created["SslPolicy"] == _DEFAULT_SSL_POLICY, (
        f"CreateListener with no SslPolicy returned {created['SslPolicy']!r}, expected the "
        f"default {_DEFAULT_SSL_POLICY!r}"
    )

    described = elb.describe_listeners(ListenerArns=[listener_arn])["Listeners"][0]
    assert described["ListenerArn"] == listener_arn, (
        f"DescribeListeners returned listener {described['ListenerArn']!r}, expected {listener_arn!r}"
    )
    assert described["SslPolicy"] == _DEFAULT_SSL_POLICY, (
        f"DescribeListeners reported SslPolicy {described['SslPolicy']!r} for a listener created "
        f"with none, expected the default {_DEFAULT_SSL_POLICY!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
