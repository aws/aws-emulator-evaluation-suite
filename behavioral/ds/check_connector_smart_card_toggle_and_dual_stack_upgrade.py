"""connector-smart-card-toggle-and-dual-stack-upgrade."""
from __future__ import annotations

import datetime
import ipaddress
import itertools
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connector-smart-card-toggle-and-dual-stack-upgrade"
GROUP = "state-machine"
SERVICES = ["ds"]

_VPC_CIDR = "10.71.0.0/16"
# Bound on the difference between this host's clock and the service's.
_CLOCK_SKEW = datetime.timedelta(seconds=30)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, *, what: str, interval_s: float, failed=None):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s to ``interval_s``; raise on
    ``failed(value)`` or when the time left before cleanup runs out."""
    deadline = time.monotonic() + max(60.0, ctx.time_left() - 1500.0)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if failed is not None and failed(value):
            raise AssertionError(f"{what} reached a failed state: {value!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached before the deadline; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, interval_s)


def _directory(ds, directory_id: str) -> dict:
    return ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"][0]


def _remove_directory(ds, directory_id: str, budget_s: float) -> None:
    """Delete a directory once it leaves its create stages, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            found = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("EntityDoesNotExistException", "DirectoryDoesNotExistException"):
                return
            raise
        if not found:  # a deleted directory may answer with an empty description list
            return
        stage = found[0]["Stage"]
        if stage not in ("Requested", "Creating", "Deleting", "Updating"):
            try:
                ds.delete_directory(DirectoryId=directory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] in ("EntityDoesNotExistException", "DirectoryDoesNotExistException"):
                    return
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"directory still present in stage {stage!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 60.0)


def _remove_network_object(delete, budget_s: float = 420.0) -> None:
    """Delete a subnet or VPC, waiting out the interfaces a deleted directory releases late."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("InvalidSubnetID.NotFound", "InvalidVpcID.NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2.5, 120.0)
    raise AssertionError("network object still has dependencies after 10 delete attempts")


def _ca_certificate_pem() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Corp Badge Issuing CA")])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _smart_card_entry(ds, connector_id: str):
    rows = ds.describe_client_authentication_settings(DirectoryId=connector_id, Type="SmartCard")[
        "ClientAuthenticationSettingsInfo"
    ]
    return [r for r in rows if r.get("Type") == "SmartCard"]


def _own_network(ctx, ec2):
    """A VPC with an Amazon-provided IPv6 block and one dual-stack subnet in each available zone."""
    tag = [{"Key": "Name", "Value": ctx.unique_name("sim2real-dsnet-")}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _remove_network_object(lambda: ec2.delete_vpc(VpcId=v)))

    def ipv6_block():
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        return [a for a in vpc.get("Ipv6CidrBlockAssociationSet", []) if a["Ipv6CidrBlockState"]["State"] == "associated"]

    block = _wait(ctx, ipv6_block, bool, what="the VPC's IPv6 block", interval_s=5.0)[0]["Ipv6CidrBlock"]
    network6 = ipaddress.ip_network(block)
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}, {"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )[:6]
    assert len(zones) >= 2, f"the region offers {len(zones)} available zones, two are needed: {zones!r}"
    network4 = ipaddress.ip_network(_VPC_CIDR)
    subnet_ids = []
    for zone, cidr4, cidr6 in zip(zones, network4.subnets(new_prefix=24), network6.subnets(new_prefix=64)):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=str(cidr4),
            Ipv6CidrBlock=str(cidr6),
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=subnet_id: _remove_network_object(lambda: ec2.delete_subnet(SubnetId=s)))
        subnet_ids.append(subnet_id)
    return vpc_id, subnet_ids, network6


def _create_managed_directory(ds, subnet_ids, *, VpcId, **settings):
    """CreateMicrosoftAD on the first pair of subnets whose zones Directory Service accepts;
    a refusal that names a zone moves on to the next pair, any other refusal raises."""
    for pair in itertools.combinations(subnet_ids, 2):
        try:
            answer = ds.create_microsoft_ad(VpcSettings={"VpcId": VpcId, "SubnetIds": list(pair)}, **settings)
        except ClientError as exc:
            error = exc.response["Error"]
            if error["Code"] in ("ClientException", "InvalidParameterException", "UnsupportedOperationException") and (
                "zone" in error.get("Message", "").lower()
            ):
                continue
            raise
        return answer["DirectoryId"], list(pair)
    raise AssertionError(f"Directory Service accepted no pair of the zones of subnets {subnet_ids!r}")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AD Connector with a registered CA turns smart card sign-in on and off as described, and an
    IPv4 Managed Microsoft AD moved to Dual-stack serves DNS on IPv6 addresses inside its own VPC.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/admin-guide/ad_connector_clientauth.html
    Reference: https://docs.aws.amazon.com/directoryservice/latest/admin-guide/ms_ad_update-directory-type.html
    """
    ds = ctx.client("ds")
    ec2 = ctx.client("ec2")
    vpc_id, subnet_ids, network6 = _own_network(ctx, ec2)

    domain = f"{ctx.unique_name('sim2real-sc')}.example.com"
    short_name = "SC" + secrets.token_hex(4).upper()
    password = "Qv7#" + secrets.token_urlsafe(14) + "z9"
    labels = [{"Key": "sim2real", "Value": CHECK}]

    managed_id, pair = _create_managed_directory(
        ds, subnet_ids,
        Name=domain,
        ShortName=short_name,
        Password=password,
        Description="sim2real managed domain for a connector",
        VpcId=vpc_id,
        Edition="Standard",
        Tags=labels,
    )
    ctx.on_cleanup(lambda d=managed_id: _remove_directory(ds, d, 1500.0))
    managed = _wait(
        ctx, lambda: _directory(ds, managed_id), lambda d: d["Stage"] == "Active",
        what="the managed directory Active", interval_s=90.0,
        failed=lambda d: d["Stage"] in ("Failed", "Impaired", "Inoperable"),
    )
    dns_ipv4 = sorted(managed["DnsIpAddrs"])
    assert managed.get("NetworkType", "IPv4") == "IPv4", (
        f"a directory created without NetworkType reports {managed.get('NetworkType')!r}, expected IPv4"
    )
    assert not managed.get("DnsIpv6Addrs"), f"an IPv4 directory lists IPv6 DNS addresses {managed['DnsIpv6Addrs']!r}"

    connector_id = ds.connect_directory(
        Name=domain,
        ShortName=short_name,
        Password=password,
        Description="sim2real connector for smart card sign in",
        Size="Small",
        ConnectSettings={
            "VpcId": vpc_id,
            "SubnetIds": pair,
            "CustomerDnsIps": dns_ipv4,
            "CustomerUserName": "Admin",
        },
        Tags=labels,
    )["DirectoryId"]
    ctx.on_cleanup(lambda d=connector_id: _remove_directory(ds, d, 900.0))
    connector = _wait(
        ctx, lambda: _directory(ds, connector_id), lambda d: d["Stage"] == "Active",
        what="the connector Active", interval_s=30.0,
        failed=lambda d: d["Stage"] in ("Failed", "Impaired", "Inoperable"),
    )
    assert connector["Type"] == "ADConnector", f"ConnectDirectory made a {connector['Type']!r} directory"

    before = _smart_card_entry(ds, connector_id)
    assert len(before) == 1 and before[0]["Status"] == "Disabled", (
        f"a new connector does not report smart card sign-in once as Disabled: {before!r}"
    )

    certificate_id = ds.register_certificate(
        DirectoryId=connector_id, CertificateData=_ca_certificate_pem(), Type="ClientCertAuth"
    )["CertificateId"]
    ctx.on_cleanup(_teardown(
        lambda c=certificate_id: ds.deregister_certificate(DirectoryId=connector_id, CertificateId=c),
        "CertificateDoesNotExistException", "DirectoryDoesNotExistException",
    ))
    registered = _wait(
        ctx,
        lambda: ds.describe_certificate(DirectoryId=connector_id, CertificateId=certificate_id)["Certificate"],
        lambda c: c["State"] == "Registered",
        what="the CA certificate Registered", interval_s=10.0,
        failed=lambda c: c["State"] == "RegisterFailed",
    )
    assert registered["Type"] == "ClientCertAuth", f"the CA certificate registered as {registered['Type']!r}"

    enabled_from = datetime.datetime.now(datetime.timezone.utc) - _CLOCK_SKEW
    ds.enable_client_authentication(DirectoryId=connector_id, Type="SmartCard")
    ctx.on_cleanup(_teardown(
        lambda: ds.disable_client_authentication(DirectoryId=connector_id, Type="SmartCard"),
        "InvalidClientAuthStatusException", "DirectoryDoesNotExistException",
    ))
    on = _wait(
        ctx, lambda: _smart_card_entry(ds, connector_id),
        lambda rows: len(rows) == 1 and rows[0]["Status"] == "Enabled",
        what="smart card sign-in Enabled", interval_s=10.0,
    )[0]
    enabled_by = datetime.datetime.now(datetime.timezone.utc) + _CLOCK_SKEW
    assert enabled_from <= on["LastUpdatedDateTime"] <= enabled_by, (
        f"the Enabled entry's LastUpdatedDateTime {on['LastUpdatedDateTime']!r} lies outside the enable call "
        f"({enabled_from!r} to {enabled_by!r})"
    )

    _wait(  # keeps the disable's timestamp clear of the enable's
        ctx, lambda: datetime.datetime.now(datetime.timezone.utc),
        lambda now: now > on["LastUpdatedDateTime"] + datetime.timedelta(seconds=2),
        what="the clock past the Enabled entry's LastUpdatedDateTime", interval_s=2.0,
    )
    ds.disable_client_authentication(DirectoryId=connector_id, Type="SmartCard")
    off = _wait(
        ctx, lambda: _smart_card_entry(ds, connector_id),
        lambda rows: len(rows) == 1 and rows[0]["Status"] == "Disabled",
        what="smart card sign-in Disabled", interval_s=10.0,
    )[0]
    assert off["LastUpdatedDateTime"] > on["LastUpdatedDateTime"], (
        f"disabling did not advance LastUpdatedDateTime from {on['LastUpdatedDateTime']!r} to {off['LastUpdatedDateTime']!r}"
    )
    every_type = ds.describe_client_authentication_settings(DirectoryId=connector_id)["ClientAuthenticationSettingsInfo"]
    smart_rows = [r for r in every_type if r.get("Type") == "SmartCard"]
    assert [r["Status"] for r in smart_rows] == ["Disabled"], (
        f"the untyped listing does not show smart card sign-in as Disabled once: {every_type!r}"
    )
    still_listed = ds.list_certificates(DirectoryId=connector_id)["CertificatesInfo"]
    assert [c["CertificateId"] for c in still_listed] == [certificate_id], (
        f"turning smart card sign-in off changed the registered CA set to {still_listed!r}"
    )

    ds.update_directory_setup(
        DirectoryId=managed_id, UpdateType="NETWORK", NetworkUpdateSettings={"NetworkType": "Dual-stack"}
    )
    upgraded = _wait(
        ctx, lambda: _directory(ds, managed_id),
        lambda d: d["Stage"] == "Active" and d.get("NetworkType") == "Dual-stack" and bool(d.get("DnsIpv6Addrs")),
        what="the managed directory Active on Dual-stack", interval_s=90.0,
        failed=lambda d: d["Stage"] in ("Failed", "Impaired", "Inoperable"),
    )
    assert sorted(upgraded["DnsIpAddrs"]) == dns_ipv4, (
        f"the Dual-stack update changed the IPv4 DNS addresses from {dns_ipv4!r} to {upgraded['DnsIpAddrs']!r}"
    )
    ipv6 = [ipaddress.ip_address(a) for a in upgraded["DnsIpv6Addrs"]]
    assert len(ipv6) == len(dns_ipv4), (
        f"{len(dns_ipv4)} domain controllers but {len(ipv6)} IPv6 DNS addresses: {upgraded['DnsIpv6Addrs']!r}"
    )
    outside = [str(a) for a in ipv6 if a not in network6]
    assert not outside, f"IPv6 DNS addresses {outside!r} lie outside the directory's own VPC block {network6}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
