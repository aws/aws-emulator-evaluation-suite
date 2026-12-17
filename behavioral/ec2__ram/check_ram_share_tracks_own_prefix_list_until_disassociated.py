"""ram-share-tracks-own-prefix-list-until-disassociated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ram-share-tracks-own-prefix-list-until-disassociated"
GROUP = "sharing"
SERVICES = ["ec2", "ram"]

_ENTRIES = ["198.51.100.0/24", "203.0.113.0/24"]
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _wait_for(read, done, what, *, budget_s=90.0):
    """Poll ``read`` until ``done`` holds for its value; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _share_resources(ram, share_arn):
    pages = ram.get_paginator("list_resources").paginate(
        resourceOwner="SELF", resourceShareArns=[share_arn]
    )
    return [(r["arn"], r["type"]) for page in pages for r in page["resources"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A customer-managed prefix list a resource share is created with is listed by RAM as an
    ec2:PrefixList, the share holds only the AWS-managed ec2:PrefixList permission, and
    disassociating the list leaves it intact.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/work-with-shared-prefixes.html
    """
    ec2 = ctx.client("ec2")
    ram = ctx.client("ram")

    pl = ec2.create_managed_prefix_list(
        PrefixListName=ctx.unique_name("sim2real-xsvc-pl-"),
        AddressFamily="IPv4",
        MaxEntries=len(_ENTRIES),
        Entries=[{"Cidr": c} for c in _ENTRIES],
        TagSpecifications=[
            {"ResourceType": "prefix-list", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["PrefixList"]
    pl_id, pl_arn = pl["PrefixListId"], pl["PrefixListArn"]
    assert re.fullmatch(r"pl-[0-9a-f]+", pl_id), f"prefix list id {pl_id!r}"
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_managed_prefix_list(PrefixListId=pl_id),
                  "InvalidPrefixListID.NotFound")
    )
    pl_arn_form = rf"arn:aws:ec2:{ctx.region}:{ctx.account}:prefix-list/{pl_id}"
    assert re.fullmatch(pl_arn_form, pl_arn), f"prefix list ARN {pl_arn!r}"
    _wait_for(
        lambda: ec2.describe_managed_prefix_lists(PrefixListIds=[pl_id])["PrefixLists"][0]["State"],
        lambda s: s == "create-complete", "prefix list create-complete",
    )

    share = ram.create_resource_share(
        name=ctx.unique_name("sim2real-xsvc-share-"),
        resourceArns=[pl_arn],
        allowExternalPrincipals=False,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["resourceShare"]
    share_arn = share["resourceShareArn"]
    ctx.on_cleanup(
        _teardown(lambda: ram.delete_resource_share(resourceShareArn=share_arn),
                  "UnknownResourceException")
    )
    share_arn_form = rf"arn:aws:ram:{ctx.region}:{ctx.account}:resource-share/{_UUID}"
    assert re.fullmatch(share_arn_form, share_arn), f"resource share ARN {share_arn!r}"

    def _assoc_status():
        assocs = ram.get_resource_share_associations(
            associationType="RESOURCE", resourceShareArns=[share_arn], resourceArn=pl_arn
        )["resourceShareAssociations"]
        return [a["status"] for a in assocs]

    _wait_for(_assoc_status, lambda s: s == ["ASSOCIATED"], "prefix list ASSOCIATED")

    listed = _wait_for(
        lambda: _share_resources(ram, share_arn), lambda r: bool(r), "share resources listed"
    )
    assert listed == [(pl_arn, "ec2:PrefixList")], f"ListResources for the share returned {listed!r}"

    perms = ram.list_resource_share_permissions(resourceShareArn=share_arn)["permissions"]
    got_perms = [(p["arn"], p.get("resourceType")) for p in perms]
    assert got_perms == [
        ("arn:aws:ram::aws:permission/AWSRAMDefaultPermissionPrefixList", "ec2:PrefixList")
    ], f"share permissions were {got_perms!r}"

    ram.disassociate_resource_share(resourceShareArn=share_arn, resourceArns=[pl_arn])
    _wait_for(_assoc_status, lambda s: s == ["DISASSOCIATED"], "prefix list DISASSOCIATED")
    remaining = _wait_for(
        lambda: _share_resources(ram, share_arn), lambda r: not r, "share resources emptied"
    )
    assert remaining == [], f"ListResources still lists {remaining!r} after disassociation"

    # The prefix list itself is untouched by leaving the share.
    after = ec2.describe_managed_prefix_lists(PrefixListIds=[pl_id])["PrefixLists"][0]
    assert (after["State"], after["Version"]) == ("create-complete", pl["Version"]), (
        f"prefix list after disassociation: state {after['State']!r}, version {after['Version']!r}"
    )
    entries = sorted(
        e["Cidr"] for e in ec2.get_managed_prefix_list_entries(PrefixListId=pl_id)["Entries"]
    )
    assert entries == sorted(_ENTRIES), f"prefix list entries after disassociation: {entries!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
