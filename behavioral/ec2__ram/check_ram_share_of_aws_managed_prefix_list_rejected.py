"""ram-share-of-aws-managed-prefix-list-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ram-share-of-aws-managed-prefix-list-rejected"
GROUP = "sharing"
SERVICES = ["ec2", "ram"]

_DOC_RANGE = "198.51.100.0/24"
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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected RAM to refuse the association, but it answered {result!r}")


def _settled_associations(ram, share_arn, *, budget_s=60.0):
    """Resource associations of the share once none is still ASSOCIATING."""
    deadline = time.monotonic() + budget_s
    while True:
        assocs = ram.get_resource_share_associations(
            associationType="RESOURCE", resourceShareArns=[share_arn]
        )["resourceShareAssociations"]
        if assocs and all(a["status"] != "ASSOCIATING" for a in assocs):
            return assocs
        if time.monotonic() > deadline:
            raise AssertionError(f"associations never settled within {budget_s}s: {assocs!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RAM refuses to add an AWS-managed prefix list to a resource share with
    OperationNotPermittedException, while the same share holds a prefix list the account owns.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/work-with-shared-prefixes.html
    """
    ec2 = ctx.client("ec2")
    ram = ctx.client("ram")

    own = ec2.create_managed_prefix_list(
        PrefixListName=ctx.unique_name("sim2real-xsvc-pl-"),
        AddressFamily="IPv4",
        MaxEntries=1,
        Entries=[{"Cidr": _DOC_RANGE}],
        TagSpecifications=[
            {"ResourceType": "prefix-list", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["PrefixList"]
    own_id, own_arn = own["PrefixListId"], own["PrefixListArn"]
    assert re.fullmatch(r"pl-[0-9a-f]+", own_id), f"prefix list id {own_id!r}"
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_managed_prefix_list(PrefixListId=own_id),
                  "InvalidPrefixListID.NotFound")
    )
    own_arn_form = rf"arn:aws:ec2:{ctx.region}:{ctx.account}:prefix-list/{own_id}"
    assert re.fullmatch(own_arn_form, own_arn), f"prefix list ARN {own_arn!r}"

    share = ram.create_resource_share(
        name=ctx.unique_name("sim2real-xsvc-share-"),
        resourceArns=[own_arn],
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

    # Positive control: the prefix list this account owns joins the share.
    before = _settled_associations(ram, share_arn)
    assert [(a["associatedEntity"], a["status"]) for a in before] == [(own_arn, "ASSOCIATED")], (
        f"own prefix list did not associate: {[(a['associatedEntity'], a['status']) for a in before]!r}"
    )

    managed = ec2.describe_managed_prefix_lists(
        Filters=[{"Name": "prefix-list-name", "Values": [f"com.amazonaws.{ctx.region}.s3"]}]
    )["PrefixLists"]
    assert len(managed) == 1, f"expected one S3 AWS-managed prefix list, got {len(managed)}"
    managed_arn = managed[0]["PrefixListArn"]
    managed_arn_form = rf"arn:aws:ec2:{ctx.region}:aws:prefix-list/pl-[0-9a-f]+"
    assert re.fullmatch(managed_arn_form, managed_arn), f"S3 prefix list ARN {managed_arn!r}"
    assert managed[0]["OwnerId"] == "AWS", f"S3 prefix list owner was {managed[0]['OwnerId']!r}"

    got = _refusal(
        lambda: ram.associate_resource_share(resourceShareArn=share_arn, resourceArns=[managed_arn])
    )
    assert got == (
        "OperationNotPermittedException",
        f"You cannot share resources that are owned by other AWS accounts. Resource {managed_arn} "
        "is not owned by your account. Remove the resource and try again.",
    ), f"sharing an AWS-managed prefix list answered {got!r}"

    # The refused prefix list never reached the share; the owned one is still associated.
    after = _settled_associations(ram, share_arn)
    entities = sorted((a["associatedEntity"], a["status"]) for a in after)
    assert entities == [(own_arn, "ASSOCIATED")], (
        f"share associations after the refusal were {entities!r}"
    )
    listed = [
        r["arn"]
        for page in ram.get_paginator("list_resources").paginate(
            resourceOwner="SELF", resourceShareArns=[share_arn]
        )
        for r in page["resources"]
    ]
    assert listed == [own_arn], f"ListResources for the share returned {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
