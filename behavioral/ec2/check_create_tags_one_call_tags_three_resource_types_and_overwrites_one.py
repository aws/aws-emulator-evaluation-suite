"""create-tags-one-call-tags-three-resource-types-and-overwrites-one."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-one-call-tags-three-resource-types-and-overwrites-one"
GROUP = "tagging"
SERVICES = ["ec2"]


def _gone_ok(undo, *not_found: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _tag_rows(ec2, key: str, ids: list) -> dict:
    """resource id -> (resource type, value) for ``key`` on ``ids``, paged to the end."""
    rows = {}
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "key", "Values": [key]}, {"Name": "resource-id", "Values": ids}]
    )
    for page in pages:
        for t in page["Tags"]:
            rows[t["ResourceId"]] = (t["ResourceType"], t["Value"])
    return rows


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One CreateTags call naming a security group, a network ACL and a launch template sets the
    tag on all three, overwriting the value one already held and keeping its other tags; DescribeTags
    and each resource's own describe report the new value under its resource type.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags_Console.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-tagmix-")
    key = "tier"
    marker = {"Key": "sim2real", "Value": name}

    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real tag batch", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [marker, {"Key": key, "Value": "before"}]}],
    )["GroupId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    assert sg.startswith("sg-"), f"CreateSecurityGroup returned {sg!r}"

    acl = ec2.create_network_acl(
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "network-acl", "Tags": [marker]}],
    )["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_network_acl(NetworkAclId=acl),
                            "InvalidNetworkAclID.NotFound"))
    assert acl.startswith("acl-"), f"CreateNetworkAcl returned {acl!r}"

    lt = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [marker]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_launch_template(LaunchTemplateId=lt),
                            "InvalidLaunchTemplateId.NotFound"))
    assert lt.startswith("lt-"), f"CreateLaunchTemplate returned {lt!r}"

    ids = [sg, acl, lt]
    ec2.create_tags(Resources=ids, Tags=[{"Key": key, "Value": "after"}])

    want = {sg: ("security-group", "after"), acl: ("network-acl", "after"),
            lt: ("launch-template", "after")}
    deadline = time.monotonic() + 60
    while True:
        rows = _tag_rows(ec2, key, ids)
        if rows == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert rows == want, f"DescribeTags for {key!r} read {rows!r}, expected {want!r}"

    sg_tags = {t["Key"]: t["Value"]
               for t in ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["Tags"]}
    assert sg_tags == {"sim2real": name, key: "after"}, (
        f"the security group's own tags read {sg_tags!r}"
    )
    acl_tags = {t["Key"]: t["Value"]
                for t in ec2.describe_network_acls(NetworkAclIds=[acl])["NetworkAcls"][0]["Tags"]}
    assert acl_tags == {"sim2real": name, key: "after"}, f"the network ACL's tags read {acl_tags!r}"
    lt_tags = {t["Key"]: t["Value"] for t in ec2.describe_launch_templates(
        LaunchTemplateIds=[lt])["LaunchTemplates"][0]["Tags"]}
    assert lt_tags == {"sim2real": name, key: "after"}, f"the launch template's tags read {lt_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
