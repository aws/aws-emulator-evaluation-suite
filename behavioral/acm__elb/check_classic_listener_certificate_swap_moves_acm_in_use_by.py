"""classic-listener-certificate-swap-moves-acm-in-use-by."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-listener-certificate-swap-moves-acm-in-use-by"
GROUP = "listener-certificates"
SERVICES = ["acm", "elb"]

_INTERFACE_WAIT_S = 480.0
_USERS_WAIT_S = 120.0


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


def _error_of(call) -> tuple[str, str]:
    """The ``(code, message)`` pair ``call()`` is refused with; an accepted call raises."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _make_cert(host: str) -> tuple[bytes, bytes]:
    """PEM certificate and key for ``host``, self-signed and valid for a few weeks."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    t0 = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    built = (
        x509.CertificateBuilder()
        .subject_name(dn)
        .issuer_name(dn)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(t0)
        .not_valid_after(t0 + datetime.timedelta(days=21))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return built.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _poll(read, settled, *, budget_s: float, what: str):
    """Read until ``settled(value)``; raise with the last value once ``budget_s`` passes."""
    limit = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _users(acm, arn: str) -> list[str]:
    return acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", [])


def _delete_when_unused(acm, arn: str) -> None:
    _poll(lambda: _users(acm, arn), lambda u: not u, budget_s=_USERS_WAIT_S, what="no users")
    acm.delete_certificate(CertificateArn=arn)


def _delete_balancer(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete the load balancer and wait for its network interfaces to go."""
    elb.delete_load_balancer(LoadBalancerName=name)
    flt = [{"Name": "vpc-id", "Values": [vpc_id]},
           {"Name": "description", "Values": [f"ELB {name}"]}]
    _poll(lambda: ec2.describe_network_interfaces(Filters=flt)["NetworkInterfaces"],
          lambda enis: not enis, budget_s=_INTERFACE_WAIT_S, what=f"{name} interfaces released")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Replacing a classic HTTPS listener's certificate moves the load balancer from the old
    certificate's ACM InUseBy to the new one's: the new one cannot be deleted while in use
    (ResourceInUseException), and the released one can.
    """
    acm = ctx.client("acm")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-")
    label = [{"Key": "sim2real", "Value": CHECK}]

    arns = []
    for side in ("first", "second"):
        pem, key = _make_cert(f"{side}.{name}.example.com")
        arn = acm.import_certificate(Certificate=pem, PrivateKey=key, Tags=label)["CertificateArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_when_unused(acm, a), "ResourceNotFoundException"))
        fields = arn.split(":")
        assert fields[2:5] == ["acm", ctx.region, ctx.account] and fields[5].startswith("certificate/"), (
            f"ImportCertificate returned an ARN outside this account and Region: {arn!r}"
        )
        arns.append(arn)
    old_arn, new_arn = arns
    lb_arn = f"arn:{old_arn.split(':')[1]}:elasticloadbalancing:{ctx.region}:{ctx.account}:loadbalancer/{name}"

    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[{"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP",
                    "InstancePort": 80, "SSLCertificateId": old_arn}],
        Subnets=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Scheme="internal",
        Tags=label,
    )
    ctx.on_cleanup(
        _teardown(lambda: _delete_balancer(elb, ec2, name, net.vpc_id), "LoadBalancerNotFound"),
        holds_earlier=True,
    )
    _poll(lambda: _users(acm, old_arn), lambda u: u == [lb_arn], budget_s=_USERS_WAIT_S,
          what="the first certificate listing the load balancer")
    assert _users(acm, new_arn) == [], "the unattached second certificate already lists a user"

    elb.set_load_balancer_listener_ssl_certificate(
        LoadBalancerName=name, LoadBalancerPort=443, SSLCertificateId=new_arn
    )
    lb = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    served = [d["Listener"].get("SSLCertificateId") for d in lb["ListenerDescriptions"]]
    assert served == [new_arn], f"after the swap the listener reads {len(served)} entries, not the new ARN"

    _poll(lambda: _users(acm, new_arn), lambda u: u == [lb_arn], budget_s=_USERS_WAIT_S,
          what="the second certificate listing the load balancer")
    _poll(lambda: _users(acm, old_arn), lambda u: u == [], budget_s=_USERS_WAIT_S,
          what="the first certificate releasing the load balancer")

    refused = _error_of(lambda: acm.delete_certificate(CertificateArn=new_arn))
    assert refused == ("ResourceInUseException", f"Certificate {new_arn} in account {ctx.account} is in use."), (
        f"deleting the certificate the listener now uses answered {refused!r}"
    )
    assert _users(acm, new_arn) == [lb_arn], "the refused delete changed the certificate's users"

    acm.delete_certificate(CertificateArn=old_arn)
    gone = _error_of(lambda: acm.describe_certificate(CertificateArn=old_arn))
    assert gone == ("ResourceNotFoundException", f"Could not find certificate {old_arn}."), (
        f"reading the released and deleted certificate answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
