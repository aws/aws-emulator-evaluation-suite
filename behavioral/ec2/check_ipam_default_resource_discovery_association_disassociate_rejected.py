"""ipam-default-resource-discovery-association-disassociate-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-default-resource-discovery-association-disassociate-rejected"
GROUP = "ipam"
SERVICES = ["ec2"]


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _labels(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _settle(read, done, what, budget_s=240.0):
    """Poll ``read`` until ``done`` holds on its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _associations(ec2, ipam_id):
    rows, token = [], None
    while True:
        kw = {"Filters": [{"Name": "ipam-id", "Values": [ipam_id]}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_ipam_resource_discovery_associations(**kw)
        rows += page["IpamResourceDiscoveryAssociations"]
        token = page.get("NextToken")
        if not token:
            return {r["IpamResourceDiscoveryAssociationId"]: r for r in rows}


def _ipam_state(ec2, ipam_id):
    try:
        rows = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return "gone"
        raise
    return rows[0]["State"] if rows else "gone"


def _delete_ipam(ec2, ipam_id):
    try:
        ec2.delete_ipam(IpamId=ipam_id, Cascade=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
            raise
    _settle(lambda: _ipam_state(ec2, ipam_id), lambda s: s in ("gone", "delete-complete"), "IPAM deletion")


def _disassociate(ec2, ipam_id, assoc_id):
    try:
        ec2.disassociate_ipam_resource_discovery(IpamResourceDiscoveryAssociationId=assoc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamResourceDiscoveryAssociationId.NotFound":
            raise
    _settle(lambda: _associations(ec2, ipam_id).get(assoc_id, {}).get("State", "gone"),
            lambda s: s in ("gone", "disassociate-complete"), "the association's removal")


def _delete_discovery(ec2, rd_id):
    try:
        ec2.delete_ipam_resource_discovery(IpamResourceDiscoveryId=rd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamResourceDiscoveryId.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """The association CreateIpam makes to its default resource discovery cannot be disassociated
    (IncorrectState) and stays associate-complete, while an added discovery's association can be.

    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/res-disc-work-with-disassociate.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ipamrda-")

    extra = ec2.create_ipam_resource_discovery(
        Description=name, OperatingRegions=[{"RegionName": ctx.region}],
        TagSpecifications=_labels("ipam-resource-discovery", name))["IpamResourceDiscovery"]
    extra_id = extra["IpamResourceDiscoveryId"]
    ctx.on_cleanup(lambda: _delete_discovery(ec2, extra_id))
    assert extra_id.startswith("ipam-res-disco-"), (
        f"CreateIpamResourceDiscovery returned an id of shape {extra_id[:15]!r}, expected ipam-res-disco-<hex>")

    ipam = ec2.create_ipam(Description=name, Tier="advanced", OperatingRegions=[{"RegionName": ctx.region}],
                           TagSpecifications=_labels("ipam", name))["Ipam"]
    ipam_id = ipam["IpamId"]
    ctx.on_cleanup(lambda: _delete_ipam(ec2, ipam_id))
    default_assoc = ipam["DefaultResourceDiscoveryAssociationId"]
    default_rd = ipam["DefaultResourceDiscoveryId"]
    shapes = {"DefaultResourceDiscoveryId": (default_rd, "ipam-res-disco-"),
              "DefaultResourceDiscoveryAssociationId": (default_assoc, "ipam-res-disco-assoc-")}
    for field, (value, prefix) in shapes.items():
        assert value.startswith(prefix) and len(value) > len(prefix), (
            f"CreateIpam returned {field} of shape {value[:len(prefix)]!r}, expected {prefix}<hex>")
    assert ipam_id.startswith("ipam-") and not ipam_id.startswith("ipam-res-"), (
        f"CreateIpam returned IpamId of shape {ipam_id[:9]!r}, expected ipam-<hex>")
    assert default_rd != extra_id, "the IPAM's default discovery reuses the separately created discovery's id"
    assert ipam["ResourceDiscoveryAssociationCount"] == 1, (
        f"a new IPAM reports {ipam['ResourceDiscoveryAssociationCount']!r} discovery associations, expected 1")
    _settle(lambda: _ipam_state(ec2, ipam_id), lambda s: s == "create-complete", "IPAM creation")

    rows = _settle(lambda: _associations(ec2, ipam_id),
                   lambda m: m.get(default_assoc, {}).get("State") == "associate-complete",
                   "the default association")
    row = rows[default_assoc]
    assert (row["IsDefault"], row["IpamResourceDiscoveryId"], row["IpamId"]) == (True, default_rd, ipam_id), (
        f"the default association reads IsDefault={row['IsDefault']!r}, discovery match "
        f"{row['IpamResourceDiscoveryId'] == default_rd!r}, IPAM match {row['IpamId'] == ipam_id!r}")

    added = ec2.associate_ipam_resource_discovery(
        IpamId=ipam_id, IpamResourceDiscoveryId=extra_id,
        TagSpecifications=_labels("ipam-resource-discovery-association", name),
    )["IpamResourceDiscoveryAssociation"]["IpamResourceDiscoveryAssociationId"]
    ctx.on_cleanup(lambda: _disassociate(ec2, ipam_id, added))
    assert added.startswith("ipam-res-disco-assoc-") and added != default_assoc, (
        f"AssociateIpamResourceDiscovery returned an id of shape {added[:21]!r}, expected a new "
        f"ipam-res-disco-assoc-<hex>")
    rows = _settle(lambda: _associations(ec2, ipam_id),
                   lambda m: m.get(added, {}).get("State") == "associate-complete", "the added association")
    assert rows[added]["IsDefault"] is False, f"the added association reads IsDefault={rows[added]['IsDefault']!r}"

    got = _refusal(lambda: ec2.disassociate_ipam_resource_discovery(
        IpamResourceDiscoveryAssociationId=default_assoc))
    assert got == ("IncorrectState", f"The specified action is not valid. The resource discovery association "
                   f"{default_assoc} is a default resource discovery association."), (
        f"disassociating the default association answered {got!r}")
    rows = _associations(ec2, ipam_id)
    assert rows.get(default_assoc, {}).get("State") == "associate-complete", (
        f"after the refusal the default association reads {rows.get(default_assoc)!r}")

    ec2.disassociate_ipam_resource_discovery(IpamResourceDiscoveryAssociationId=added)
    rows = _settle(lambda: _associations(ec2, ipam_id),
                   lambda m: m.get(added, {}).get("State", "gone") in ("gone", "disassociate-complete"),
                   "the added association's removal")
    assert rows.get(default_assoc, {}).get("State") == "associate-complete", (
        f"disassociating the added discovery changed the default association to {rows.get(default_assoc)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
