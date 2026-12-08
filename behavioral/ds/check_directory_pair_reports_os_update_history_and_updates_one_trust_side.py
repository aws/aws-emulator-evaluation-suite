"""directory-pair-reports-os-update-history-and-updates-one-trust-side."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-pair-reports-os-update-history-and-updates-one-trust-side"
GROUP = "trusts"
SERVICES = ["ds"]

_OWNER_PASSWORD = "Forest-Owner-Pw42!"
_TRUST_PASSWORD = "Forest-Link-Pw42!"
_UUID = re.compile(r"^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$")
_TRUST_MOVING = {"Creating", "Verifying", "Updating", "Deleting"}
_TRUST_BROKEN = {"Failed", "VerifyFailed", "UpdateFailed"}
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _deadline(ctx, reserve_s: float = 120.0) -> float:
    """A monotonic deadline that leaves the runner time to tear down."""
    left = ctx.time_left()
    return time.monotonic() + max(60.0, (left if left is not None else 5400.0) - reserve_s)


def _directory_gone(ds, directory_id: str) -> bool:
    try:
        found = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityDoesNotExistException":
            return True
        raise
    return not found or found[0]["Stage"] == "Deleted"


def _wait_directories(ctx, ds, ids: list[str], want: str) -> dict:
    """Poll the directories until each reaches ``want``; a Failed or Inoperable stage raises."""
    end = _deadline(ctx)
    pause = 2.0
    stages: dict = {}
    while True:
        descs = ds.describe_directories(DirectoryIds=ids)["DirectoryDescriptions"]
        stages = {d["DirectoryId"]: d for d in descs}
        bad = [d["Stage"] for d in descs if d["Stage"] in ("Failed", "Inoperable")]
        assert not bad, f"a directory reached stage {bad!r} instead of {want!r}"
        if len(stages) == len(ids) and all(d["Stage"] == want for d in descs):
            return stages
        assert time.monotonic() < end, (
            f"directories did not all reach {want!r}; stages {[d['Stage'] for d in descs]!r}"
        )
        time.sleep(pause)
        pause = min(60.0, pause * 1.5)


def _wait_directory_gone(ctx, ds, directory_id: str) -> None:
    end = _deadline(ctx, reserve_s=60.0)
    pause = 2.0
    while not _directory_gone(ds, directory_id):
        assert time.monotonic() < end, "a deleted directory was still listed at the deadline"
        time.sleep(pause)
        pause = min(60.0, pause * 1.5)


def _delete_directory(ds, directory_id: str) -> None:
    """Start the delete; the network teardown waits for the directory's interfaces to leave."""
    if _directory_gone(ds, directory_id):
        return
    try:
        ds.delete_directory(DirectoryId=directory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityDoesNotExistException":
            raise


def _trust(ds, directory_id: str, trust_id: str) -> dict | None:
    """The trust as the directory lists it, paginating, or None when it is not listed."""
    kwargs = {"DirectoryId": directory_id}
    while True:
        page = ds.describe_trusts(**kwargs)
        for t in page["Trusts"]:
            if t["TrustId"] == trust_id:
                return t
        if not page.get("NextToken"):
            return None
        kwargs["NextToken"] = page["NextToken"]


def _view(t: dict | None) -> dict | None:
    """The trust's graded fields, without its identifiers."""
    if t is None:
        return None
    keys = ("TrustState", "SelectiveAuth", "TrustDirection", "TrustType", "TrustStateReason")
    return {k: t.get(k) for k in keys}


def _wait_trust(ctx, ds, directory_id: str, trust_id: str, settled) -> dict:
    """Poll until the trust is out of a moving state and ``settled(trust)`` holds."""
    end = _deadline(ctx)
    pause = 2.0
    while True:
        t = _trust(ds, directory_id, trust_id)
        assert t is not None, "a trust the directory accepted is missing from its DescribeTrusts listing"
        state = t["TrustState"]
        assert state not in _TRUST_BROKEN, f"the trust reached {state!r}: {_view(t)!r}"
        if state not in _TRUST_MOVING and settled(t):
            return t
        assert time.monotonic() < end, f"the trust did not settle; last {_view(t)!r}"
        time.sleep(pause)
        pause = min(30.0, pause * 1.5)


def _wait_trust_gone(ctx, ds, directory_id: str, trust_id: str) -> None:
    end = _deadline(ctx)
    pause = 2.0
    while True:
        t = _trust(ds, directory_id, trust_id)
        if t is None or t["TrustState"] == "Deleted":
            return
        assert time.monotonic() < end, f"a deleted trust is still listed as {_view(t)!r}"
        time.sleep(pause)
        pause = min(30.0, pause * 1.5)


def _delete_trust(ds, directory_id: str, trust_id: str) -> None:
    if _directory_gone(ds, directory_id):
        return
    try:
        ds.delete_trust(TrustId=trust_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityDoesNotExistException":
            raise


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, got a success with keys {sorted(result)!r}")


def _activities(ds, **kwargs) -> list:
    """Every OS update activity DescribeUpdateDirectory reports, across pages."""
    out: list = []
    while True:
        page = ds.describe_update_directory(UpdateType="OS", **kwargs)
        assert "UpdateActivities" in page, f"DescribeUpdateDirectory omitted UpdateActivities: {sorted(page)!r}"
        out.extend(page["UpdateActivities"])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _delete_forwarder(ds, directory_id: str, domain: str) -> None:
    if _directory_gone(ds, directory_id):
        return
    try:
        ds.delete_conditional_forwarder(DirectoryId=directory_id, RemoteDomainName=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityDoesNotExistException":
            raise


def _revoke(ec2, group_id: str, perms: list) -> None:
    try:
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=perms)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidGroup.NotFound", "InvalidPermission.NotFound"):
            raise


def _drop_network(ctx, ec2, vpc_id: str, subnet_ids: list[str]) -> None:
    """Wait for the directories' interfaces and groups to leave the VPC, then delete it."""
    end = time.monotonic() + 1500.0
    pause = 2.0
    vpc_filter = [{"Name": "vpc-id", "Values": [vpc_id]}]
    while True:
        enis = ec2.describe_network_interfaces(Filters=vpc_filter)["NetworkInterfaces"]
        groups = [
            g for g in ec2.describe_security_groups(Filters=vpc_filter)["SecurityGroups"]
            if g["GroupName"] != "default"
        ]
        if not enis and not groups:
            break
        if time.monotonic() > end:
            raise AssertionError(f"{len(enis)} interface(s), {len(groups)} group(s) still hold the VPC")
        time.sleep(pause)
        pause = min(60.0, pause * 1.5)
    for sid in subnet_ids:
        try:
            ec2.delete_subnet(SubnetId=sid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
                raise
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _network(ctx, ec2) -> tuple[str, list[str]]:
    """A VPC with no internet gateway and two subnets in two available zones."""
    name = ctx.unique_name("sim2real-ds-trust-net-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": _TAGS + [{"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.40.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    subnet_ids: list[str] = []
    ctx.on_cleanup(lambda: _drop_network(ctx, ec2, vpc_id, subnet_ids))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region offers {len(zones)} available zone(s); a directory needs two"
    for i, zone in enumerate(zones[:2]):
        subnet_ids.append(
            ec2.create_subnet(
                VpcId=vpc_id, CidrBlock=f"10.40.{i}.0/24", AvailabilityZone=zone,
                TagSpecifications=spec("subnet"),
            )["Subnet"]["SubnetId"]
        )
    return vpc_id, subnet_ids


def _directory(ctx, ds, domain: str, netbios: str, vpc_id: str, subnet_ids: list[str]) -> str:
    directory_id = ds.create_microsoft_ad(
        Name=domain,
        ShortName=netbios,
        Password=_OWNER_PASSWORD,
        Description="sim2real trust side",
        Edition="Standard",
        VpcSettings={"VpcId": vpc_id, "SubnetIds": subnet_ids},
        Tags=_TAGS,
    )["DirectoryId"]
    ctx.on_cleanup(lambda d=directory_id: _delete_directory(ds, d))
    return directory_id


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A new directory reports no OS update activity; UpdateTrust enables selective authentication
    on one side of a verified two-way trust only, and the deleted trust and directory are then
    refused as missing.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_UpdateTrust.html
    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_DescribeUpdateDirectory.html
    Reference: https://docs.aws.amazon.com/directoryservice/latest/admin-guide/ms_ad_setup_trust.html
    """
    ds = ctx.client("ds")
    ec2 = ctx.client("ec2")
    vpc_id, subnet_ids = _network(ctx, ec2)

    stem = ctx.unique_name("sim2real-")[-12:]
    domain_a, domain_b = f"forest-a-{stem}.test", f"forest-b-{stem}.test"
    dir_a = _directory(ctx, ds, domain_a, f"FA{stem[:8].upper()}", vpc_id, subnet_ids)
    dir_b = _directory(ctx, ds, domain_b, f"FB{stem[:8].upper()}", vpc_id, subnet_ids)
    descs = _wait_directories(ctx, ds, [dir_a, dir_b], "Active")

    # Values whose exact form is graded together at the end, so one failure reports all of them.
    seen: dict = {}
    seen["os_updates"] = _activities(ds, DirectoryId=dir_a)

    # Each directory's own security group admits only itself; a trust needs each side to reach the other.
    sg = {d: descs[d]["VpcSettings"]["SecurityGroupId"] for d in (dir_a, dir_b)}
    for here, there in ((dir_a, dir_b), (dir_b, dir_a)):
        perms = [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": sg[there]}]}]
        ec2.authorize_security_group_ingress(GroupId=sg[here], IpPermissions=perms)
        ctx.on_cleanup(lambda g=sg[here], p=perms: _revoke(ec2, g, p))

    ds.create_conditional_forwarder(
        DirectoryId=dir_a, RemoteDomainName=domain_b, DnsIpAddrs=descs[dir_b]["DnsIpAddrs"]
    )
    ctx.on_cleanup(lambda: _delete_forwarder(ds, dir_a, domain_b))
    ds.create_conditional_forwarder(
        DirectoryId=dir_b, RemoteDomainName=domain_a, DnsIpAddrs=descs[dir_a]["DnsIpAddrs"]
    )
    ctx.on_cleanup(lambda: _delete_forwarder(ds, dir_b, domain_a))

    trust_a = ds.create_trust(
        DirectoryId=dir_a, RemoteDomainName=domain_b, TrustPassword=_TRUST_PASSWORD,
        TrustDirection="Two-Way", SelectiveAuth="Disabled",
    )["TrustId"]
    ctx.on_cleanup(lambda: _delete_trust(ds, dir_a, trust_a))
    trust_b = ds.create_trust(
        DirectoryId=dir_b, RemoteDomainName=domain_a, TrustPassword=_TRUST_PASSWORD,
        TrustDirection="Two-Way", SelectiveAuth="Disabled",
    )["TrustId"]
    ctx.on_cleanup(lambda: _delete_trust(ds, dir_b, trust_b))

    _wait_trust(ctx, ds, dir_b, trust_b, lambda t: t["TrustState"] in ("Created", "Verified"))
    _wait_trust(ctx, ds, dir_a, trust_a, lambda t: t["TrustState"] in ("Created", "Verified"))
    ds.verify_trust(TrustId=trust_a)
    before = _wait_trust(ctx, ds, dir_a, trust_a, lambda t: t["TrustState"] == "Verified")
    seen["before"] = (before.get("SelectiveAuth"), before["RemoteDomainName"] == domain_b)

    answer = ds.update_trust(TrustId=trust_a, SelectiveAuth="Enabled")
    assert answer.get("TrustId") == trust_a, "UpdateTrust must echo the TrustId it updated"
    assert _UUID.match(answer.get("RequestId") or ""), (
        f"UpdateTrust RequestId must be a UUID, got {answer.get('RequestId')!r}"
    )
    after = _wait_trust(ctx, ds, dir_a, trust_a, lambda t: t.get("SelectiveAuth") == "Enabled")
    seen["after"] = (after["TrustState"], after["SelectiveAuth"], after["TrustDirection"],
                     after["RemoteDomainName"] == domain_b)
    partner = _trust(ds, dir_b, trust_b)
    seen["partner"] = None if partner is None else (partner.get("SelectiveAuth"), partner["TrustDirection"])

    ds.delete_trust(TrustId=trust_a)
    ds.delete_trust(TrustId=trust_b)
    _wait_trust_gone(ctx, ds, dir_a, trust_a)
    _wait_trust_gone(ctx, ds, dir_b, trust_b)
    code, message, rid = _refusal(lambda: ds.update_trust(TrustId=trust_a, SelectiveAuth="Disabled"))
    names_trust = message.startswith(f"Trust: {trust_a} does not exist") and message.endswith(rid)
    seen["dead_trust"] = (code, names_trust or message)

    # A rule naming the partner's group would keep that group, and the VPC, from being deleted.
    for here, there in ((dir_a, dir_b), (dir_b, dir_a)):
        _revoke(ec2, sg[here], [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": sg[there]}]}])
    ds.delete_directory(DirectoryId=dir_a)
    ds.delete_directory(DirectoryId=dir_b)
    _wait_directory_gone(ctx, ds, dir_a)
    _wait_directory_gone(ctx, ds, dir_b)
    code, message, rid = _refusal(lambda: ds.describe_update_directory(DirectoryId=dir_a, UpdateType="OS"))
    names_directory = message.startswith(f"Directory: '{dir_a}' does not exist") and message.endswith(rid)
    seen["dead_directory"] = (code, names_directory or message)

    want = {
        "os_updates": [],
        "before": ("Disabled", True),
        "after": ("Verified", "Enabled", "Two-Way", True),
        "partner": ("Disabled", "Two-Way"),
        "dead_trust": ("EntityDoesNotExistException", True),
        "dead_directory": ("DirectoryDoesNotExistException", True),
    }
    for key, expected in want.items():
        assert seen[key] == expected, f"{key}: expected {expected!r}, got {seen[key]!r}; all observed {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
