"""ram-share-of-launch-template-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ram-share-of-launch-template-rejected"
GROUP = "sharing"
SERVICES = ["ec2", "ram"]

_CIDR = "192.0.2.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(fn):
    """The (code, message) ``fn`` is refused with; an accepted call raises naming its answer."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, yet it returned {out!r}")


def _until(read, ok, what, budget_s=90.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _resources(ram, share_arn):
    pages = ram.get_paginator("list_resources").paginate(
        resourceOwner="SELF", resourceShareArns=[share_arn]
    )
    return sorted((r["arn"], r["type"]) for page in pages for r in page["resources"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RAM refuses an EC2 launch template, a type it does not share, with MalformedArnException,
    while a customer-managed prefix list joins that share through the same call.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/shareable.html
    """
    ec2 = ctx.client("ec2")
    ram = ctx.client("ram")

    template = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-lt-"),
        LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]
    template_id = template["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                  "InvalidLaunchTemplateId.NotFound")
    )
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", template_id), (
        f"LaunchTemplateId {template_id!r} is not a launch template id"
    )

    plist = ec2.create_managed_prefix_list(
        PrefixListName=ctx.unique_name("sim2real-xsvc-lt-pl-"),
        AddressFamily="IPv4",
        MaxEntries=1,
        Entries=[{"Cidr": _CIDR}],
        TagSpecifications=[
            {"ResourceType": "prefix-list", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["PrefixList"]
    plist_id, plist_arn = plist["PrefixListId"], plist["PrefixListArn"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_managed_prefix_list(PrefixListId=plist_id),
                  "InvalidPrefixListID.NotFound")
    )
    assert re.fullmatch(r"pl-[0-9a-f]+", plist_id), (
        f"PrefixListId {plist_id!r} is not a prefix list id"
    )
    arn_form = re.fullmatch(
        rf"arn:([a-z-]+):ec2:{re.escape(ctx.region)}:{ctx.account}:prefix-list/{plist_id}",
        plist_arn,
    )
    assert arn_form, f"PrefixListArn {plist_arn!r} does not name the prefix list"
    partition = arn_form.group(1)
    template_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:launch-template/{template_id}"

    share_arn = ram.create_resource_share(
        name=ctx.unique_name("sim2real-xsvc-lt-share-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["resourceShare"]["resourceShareArn"]
    ctx.on_cleanup(
        _teardown(lambda: ram.delete_resource_share(resourceShareArn=share_arn),
                  "UnknownResourceException")
    )
    assert re.fullmatch(
        rf"arn:{partition}:ram:{re.escape(ctx.region)}:{ctx.account}:resource-share/[0-9a-f-]+",
        share_arn,
    ), f"resourceShareArn {share_arn!r} is not a resource share ARN"

    got = _code_and_message(
        lambda: ram.associate_resource_share(resourceShareArn=share_arn, resourceArns=[template_arn])
    )
    assert got == (
        "MalformedArnException", "You cannot share the selected resource type."
    ), f"sharing a launch template answered {got!r}"

    # Positive control: the same call accepts a type RAM shares.
    ram.associate_resource_share(resourceShareArn=share_arn, resourceArns=[plist_arn])
    expected = [(plist_arn, "ec2:PrefixList")]
    listed = _until(lambda: _resources(ram, share_arn), lambda r: r == expected,
                    "exactly the prefix list in the share")
    assert listed == expected, f"share resources were {listed!r}"

    assocs = ram.get_resource_share_associations(
        associationType="RESOURCE", resourceShareArns=[share_arn]
    )["resourceShareAssociations"]
    entities = sorted(a["associatedEntity"] for a in assocs)
    assert entities == [plist_arn], f"share associations after the refusal: {entities!r}"

    # The launch template itself is untouched by the refusal.
    seen = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"]
    assert [t["LaunchTemplateId"] for t in seen] == [template_id], f"launch templates {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
