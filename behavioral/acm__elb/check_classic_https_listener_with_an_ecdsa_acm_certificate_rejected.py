"""classic-https-listener-with-an-ecdsa-acm-certificate-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-https-listener-with-an-ecdsa-acm-certificate-rejected"
GROUP = "listener-certificates"
SERVICES = ["acm", "elb"]

_ENI_GONE_S = 480.0
_IN_USE_S = 120.0


def _teardown(undo, *not_found: str):
    """Wrap ``undo()`` so that only the resource's own not-found codes are taken as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(call) -> tuple[str, str]:
    """Code and message of the refusal ``call()`` meets; raises when the call goes through."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the request was accepted where a refusal was expected: {result!r}")


def _signed(host: str, key) -> tuple[bytes, bytes]:
    """PEM certificate self-signed by ``key`` for ``host``, and the key as unencrypted PKCS#8."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    began = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=20)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(began)
        .not_valid_after(began + datetime.timedelta(days=10))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()),
    )


def _await(probe, good, *, seconds: float, about: str):
    """Call ``probe`` until ``good(result)``; raise quoting the last result after ``seconds``."""
    cutoff = time.monotonic() + seconds
    while True:
        result = probe()
        if good(result):
            return result
        if time.monotonic() > cutoff:
            raise AssertionError(f"waited {seconds:.0f}s for {about}; last read {result!r}")
        time.sleep(2.0)


def _listener_map(elb, name: str) -> dict[int, str | None]:
    """Listener port to the certificate ARN it serves, read from DescribeLoadBalancers."""
    lb = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    return {d["Listener"]["LoadBalancerPort"]: d["Listener"].get("SSLCertificateId")
            for d in lb["ListenerDescriptions"]}


def _in_use_by(acm, arn: str) -> list[str]:
    return acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", [])


def _drop_cert(acm, arn: str) -> None:
    _await(lambda: _in_use_by(acm, arn), lambda u: not u, seconds=_IN_USE_S,
           about="the certificate to have no users")
    acm.delete_certificate(CertificateArn=arn)


def _drop_lb(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete the classic load balancer and wait for its interfaces to leave the VPC."""
    elb.delete_load_balancer(LoadBalancerName=name)
    which = [{"Name": "vpc-id", "Values": [vpc_id]},
             {"Name": "description", "Values": [f"ELB {name}"]}]
    _await(lambda: ec2.describe_network_interfaces(Filters=which)["NetworkInterfaces"],
           lambda rest: not rest, seconds=_ENI_GONE_S, about=f"{name}'s interfaces to go")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A classic load balancer refuses an HTTPS listener on an ECDSA certificate ACM holds with
    CertificateNotFound, adding nothing, while the same listener on an RSA-2048 certificate is added.

    Reference: https://repost.aws/knowledge-center/elb-ssl-tls-certificate-https
    """
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    acm = ctx.client("acm")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-")
    label = [{"Key": "sim2real", "Value": CHECK}]

    certs = {}
    for kind, key in (("ec", ec.generate_private_key(ec.SECP256R1())),
                      ("rsa", rsa.generate_private_key(public_exponent=65537, key_size=2048))):
        body, private = _signed(f"{kind}.{name}.example.com".lower(), key)
        arn = acm.import_certificate(Certificate=body, PrivateKey=private, Tags=label)[
            "CertificateArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _drop_cert(acm, a), "ResourceNotFoundException"))
        pieces = arn.split(":")
        assert pieces[2:5] == ["acm", ctx.region, ctx.account], (
            f"ImportCertificate returned an ARN outside this account and Region: {arn!r}"
        )
        certs[kind] = arn
    algos = {k: acm.describe_certificate(CertificateArn=a)["Certificate"]["KeyAlgorithm"]
             for k, a in certs.items()}
    assert algos == {"ec": "EC-prime256v1", "rsa": "RSA-2048"}, f"ACM reads the key algorithms as {algos!r}"

    def tls_listener(port: int, arn: str) -> dict:
        return {"Protocol": "HTTPS", "LoadBalancerPort": port, "InstanceProtocol": "HTTP",
                "InstancePort": 80, "SSLCertificateId": arn}

    # The RSA certificate on port 443 shows the load balancer already resolves fresh imports.
    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[tls_listener(443, certs["rsa"])],
        Subnets=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Scheme="internal",
        Tags=label,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_lb(elb, ec2, name, net.vpc_id), "LoadBalancerNotFound"),
                   holds_earlier=True)
    assert _listener_map(elb, name) == {443: certs["rsa"]}, "the load balancer lacks its RSA listener"

    answer = _rejection(lambda: elb.create_load_balancer_listeners(
        LoadBalancerName=name, Listeners=[tls_listener(8443, certs["ec"])]))
    assert answer == ("CertificateNotFound", f"Server Certificate not found for the key: {certs['ec']}"), (
        f"an HTTPS listener on the ECDSA certificate answered {answer!r}"
    )
    assert _listener_map(elb, name) == {443: certs["rsa"]}, "the refused ECDSA listener was added"
    assert _in_use_by(acm, certs["ec"]) == [], "ACM lists a user of the refused ECDSA certificate"

    elb.create_load_balancer_listeners(LoadBalancerName=name,
                                       Listeners=[tls_listener(8443, certs["rsa"])])
    now = _listener_map(elb, name)
    assert now == {443: certs["rsa"], 8443: certs["rsa"]}, (
        f"after the RSA listener on 8443 the ports read {sorted(now)!r}, expected 443 and 8443"
    )
    lb_arn = f"arn:{certs['rsa'].split(':')[1]}:elasticloadbalancing:{ctx.region}:{ctx.account}:loadbalancer/{name}"
    _await(lambda: _in_use_by(acm, certs["rsa"]), lambda u: u == [lb_arn], seconds=_IN_USE_S,
           about="ACM to list the load balancer on the RSA certificate")
    assert _in_use_by(acm, certs["ec"]) == [], "the ECDSA certificate gained a user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
