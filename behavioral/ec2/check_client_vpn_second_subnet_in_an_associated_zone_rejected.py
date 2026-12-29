"""client-vpn-second-subnet-in-an-associated-zone-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "client-vpn-second-subnet-in-an-associated-zone-rejected"
GROUP = "client-vpn"
SERVICES = ["ec2"]

_CODE = "InvalidClientVpnSubnetId.DuplicateAz"


def _server_certificate() -> tuple[bytes, bytes]:
    """A self-signed RSA-2048 certificate and key, valid for server and client authentication."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vpn.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("vpn.example.com")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _shaped(value: str, prefix: str) -> None:
    """Fail unless ``value`` is an EC2 id of the form ``<prefix>-`` and 17 lowercase hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{re.escape(prefix)}-[0-9a-f]{{17}}", value), (
        f"expected a {prefix}- id of 17 hex digits, got {value!r}"
    )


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


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _until(ctx, read, done, what: str, wanted: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + _cap(ctx, wanted)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _associations(ec2, endpoint_id: str) -> list[dict]:
    out, token = [], None
    while True:
        kw = {"ClientVpnEndpointId": endpoint_id, "MaxResults": 20}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_client_vpn_target_networks(**kw)
        out.extend(page["ClientVpnTargetNetworks"])
        token = page.get("NextToken")
        if not token:
            return out


def _status_of(ec2, endpoint_id: str, association_id: str) -> str:
    for a in _associations(ec2, endpoint_id):
        if a["AssociationId"] == association_id:
            return a["Status"]["Code"]
    return "absent"


def _disassociate(ctx, ec2, endpoint_id: str, association_id: str) -> None:
    """Disassociate unless already gone, then wait until AWS reports it disassociated."""
    if _status_of(ec2, endpoint_id, association_id) in ("absent", "disassociated"):
        return
    ec2.disassociate_client_vpn_target_network(
        ClientVpnEndpointId=endpoint_id, AssociationId=association_id
    )
    _until(ctx, lambda: _status_of(ec2, endpoint_id, association_id),
           lambda s: s in ("absent", "disassociated"), f"disassociation of {association_id}", 900.0)


def _endpoint_status(ec2, endpoint_id: str) -> str:
    try:
        found = ec2.describe_client_vpn_endpoints(ClientVpnEndpointIds=[endpoint_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidClientVpnEndpointId.NotFound":
            return "absent"
        raise
    eps = found["ClientVpnEndpoints"]
    return eps[0]["Status"]["Code"] if eps else "absent"


def _delete_endpoint(ctx, ec2, endpoint_id: str) -> None:
    if _endpoint_status(ec2, endpoint_id) in ("absent", "deleted"):
        return
    ec2.delete_client_vpn_endpoint(ClientVpnEndpointId=endpoint_id)
    _until(ctx, lambda: _endpoint_status(ec2, endpoint_id),
           lambda s: s in ("absent", "deleted"), f"deletion of {endpoint_id}", 600.0)


def _delete_subnet(ctx, ec2, subnet_id: str) -> None:
    """Delete once the endpoint's network interfaces have left the subnet."""
    _until(ctx, lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        lambda enis: not enis, f"network interfaces leaving {subnet_id}", 300.0)
    ec2.delete_subnet(SubnetId=subnet_id)


def _associate(ctx, ec2, endpoint_id: str, subnet_id: str) -> str:
    resp = ec2.associate_client_vpn_target_network(
        ClientVpnEndpointId=endpoint_id, SubnetId=subnet_id
    )
    aid = resp["AssociationId"]
    ctx.on_cleanup(_teardown(lambda a=aid: _disassociate(ctx, ec2, endpoint_id, a),
                             "InvalidClientVpnEndpointId.NotFound"))
    _shaped(aid, "cvpn-assoc")
    return aid


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second subnet in a zone that already holds a Client VPN target network is refused with
    InvalidClientVpnSubnetId.DuplicateAz; once the first is disassociated the same call succeeds.

    Reference: https://docs.aws.amazon.com/vpn/latest/clientvpn-admin/cvpn-working-target.html"""
    ec2 = ctx.client("ec2")
    acm = ctx.client("acm")
    label = [{"Key": "sim2real", "Value": CHECK}]

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available zone"
    zone = zones[0]

    cert_pem, key_pem = _server_certificate()
    cert_arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem, Tags=label)[
        "CertificateArn"
    ]
    ctx.on_cleanup(_teardown(lambda: acm.delete_certificate(CertificateArn=cert_arn),
                             "ResourceNotFoundException"))

    vpc_id = ec2.create_vpc(
        CidrBlock="10.74.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")

    subnets = []
    for cidr in ("10.74.16.0/24", "10.74.32.0/24"):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: _delete_subnet(ctx, ec2, s),
                                 "InvalidSubnetID.NotFound"))
        _shaped(sid, "subnet")
        subnets.append(sid)
    held, extra = subnets

    endpoint_id = ec2.create_client_vpn_endpoint(
        ClientCidrBlock="10.240.0.0/22",
        ServerCertificateArn=cert_arn,
        AuthenticationOptions=[{
            "Type": "certificate-authentication",
            "MutualAuthentication": {"ClientRootCertificateChainArn": cert_arn},
        }],
        ConnectionLogOptions={"Enabled": False},
        VpcId=vpc_id,
        Description=ctx.unique_name("sim2real-behav-cvpn-az-"),
        TagSpecifications=[{"ResourceType": "client-vpn-endpoint", "Tags": label}],
    )["ClientVpnEndpointId"]
    ctx.on_cleanup(_teardown(lambda: _delete_endpoint(ctx, ec2, endpoint_id),
                             "InvalidClientVpnEndpointId.NotFound"))
    _shaped(endpoint_id, "cvpn-endpoint")

    held_aid = _associate(ctx, ec2, endpoint_id, held)
    status = _until(ctx, lambda: _status_of(ec2, endpoint_id, held_aid),
                    lambda s: s in ("associated", "association-failed"),
                    f"association of {held}", 1200.0)
    assert status == "associated", f"the first association ended {status!r}"

    try:
        accepted = ec2.associate_client_vpn_target_network(
            ClientVpnEndpointId=endpoint_id, SubnetId=extra
        )
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        ctx.on_cleanup(_teardown(lambda a=accepted["AssociationId"]: _disassociate(
            ctx, ec2, endpoint_id, a), "InvalidClientVpnEndpointId.NotFound"))
        raise AssertionError(f"a second subnet in {zone} was associated: {accepted!r}")
    assert code == _CODE, f"a second subnet in the same zone gave {code!r}, expected {_CODE!r}"
    expected = f"Duplicate subnet detected in az {zone}"
    assert message == expected, f"message was {message!r}, expected {expected!r}"

    live = [(a["AssociationId"], a["TargetNetworkId"]) for a in _associations(ec2, endpoint_id)
            if a["Status"]["Code"] != "disassociated"]
    assert live == [(held_aid, held)], (
        f"after the refusal the endpoint holds {live!r}, expected only the first association"
    )

    _disassociate(ctx, ec2, endpoint_id, held_aid)
    extra_aid = _associate(ctx, ec2, endpoint_id, extra)
    status = _until(ctx, lambda: _status_of(ec2, endpoint_id, extra_aid),
                    lambda s: s in ("associated", "association-failed"),
                    f"association of {extra}", 1200.0)
    assert status == "associated", f"the retried association ended {status!r}"
    live = [a["TargetNetworkId"] for a in _associations(ec2, endpoint_id)
            if a["Status"]["Code"] == "associated"]
    assert live == [extra], f"associated subnets are {live!r}, expected only the retried one"

    # Disassociate and delete in the body, so the teardown is a backstop only.
    _disassociate(ctx, ec2, endpoint_id, extra_aid)
    _delete_endpoint(ctx, ec2, endpoint_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
