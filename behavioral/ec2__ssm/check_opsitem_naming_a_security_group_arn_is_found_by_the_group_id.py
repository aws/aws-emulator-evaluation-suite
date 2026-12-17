"""opsitem-naming-a-security-group-arn-is-found-by-the-group-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opsitem-naming-a-security-group-arn-is-found-by-the-group-id"
GROUP = "opscenter"
SERVICES = ["ec2", "ssm"]

_OPSITEM_ID = re.compile(r"^oi-[0-9a-f]{12}$")


def _undo(call, *absent: str):
    """A cleanup running ``call()``; only the listed not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return
            raise

    return run_undo


def _matching(ssm, filters: list) -> set:
    """Ids of every OpsItem the filters select, across pages."""
    ids: set = set()
    for page in ssm.get_paginator("describe_ops_items").paginate(OpsItemFilters=filters):
        ids.update(item["OpsItemId"] for item in page["OpsItemSummaries"])
    return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateOpsItem returns the new OpsItemId; an OpsItem whose /aws/resources names an EC2 security
    group's ARN is then found by a ResourceId search for the group id, and a twin naming it only as
    ordinary data is not.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-manually-create-OpsItems.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-xsvc-opssg-")
    marks = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(CidrBlock="10.63.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=label, Description="sim2real security group named by an OpsItem", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}])["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    group_arn = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["SecurityGroupArn"]

    base = {"Title": label, "Source": "ec2", "Priority": 2, "Tags": marks}
    linked_id = ssm.create_ops_item(
        Description="Unexpected inbound rule on the web tier group",
        OperationalData={"/aws/resources": {"Value": json.dumps([{"arn": group_arn}]),
                                            "Type": "SearchableString"}},
        **base)["OpsItemId"]
    ctx.on_cleanup(_undo(lambda: ssm.delete_ops_item(OpsItemId=linked_id), "OpsItemNotFoundException"))
    twin_id = ssm.create_ops_item(
        Description="The same report carrying the group id as plain data",
        OperationalData={"groupId": {"Value": group_id, "Type": "SearchableString"}},
        **base)["OpsItemId"]
    ctx.on_cleanup(_undo(lambda: ssm.delete_ops_item(OpsItemId=twin_id), "OpsItemNotFoundException"))
    assert _OPSITEM_ID.match(linked_id) and _OPSITEM_ID.match(twin_id), (
        f"OpsItemIds have lengths {len(linked_id)} and {len(twin_id)}, not the oi- form")
    assert linked_id != twin_id, "two CreateOpsItem calls returned the same OpsItemId"

    stored = ssm.get_ops_item(OpsItemId=linked_id)["OpsItem"]
    assert stored["OpsItemId"] == linked_id and stored["Status"] == "Open", (
        f"GetOpsItem returned status {stored.get('Status')!r} for the id CreateOpsItem returned")
    assert json.loads(stored["OperationalData"]["/aws/resources"]["Value"]) == [{"arn": group_arn}], (
        "the /aws/resources value did not come back as the one security group ARN")

    # The twin's own data search is the control: once it lists the twin, the twin is indexed.
    twin_filter = [{"Key": "OperationalData", "Operator": "Equal",
                    "Values": [json.dumps({"key": "groupId", "value": group_id}, separators=(",", ":"))]}]
    by_group = [{"Key": "ResourceId", "Operator": "Contains", "Values": [group_id]}]
    deadline = time.monotonic() + 90
    while True:
        twin_indexed = twin_id in _matching(ssm, twin_filter)
        hits = _matching(ssm, by_group)
        if (twin_indexed and linked_id in hits) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert twin_indexed, "the OperationalData search for groupId never listed the twin OpsItem"
    assert linked_id in hits, f"the ResourceId search for the group id missed the linked OpsItem ({len(hits)} hit(s))"
    assert twin_id not in hits, "the ResourceId search also matched the OpsItem holding the id as plain data"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
