"""create-association-batch-windows-only-document-on-a-linux-node-refused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-association-batch-windows-only-document-on-a-linux-node-refused"
GROUP = "state-manager"
SERVICES = ["ssm"]

_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_NODE_TYPE = "t3.micro"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
# The refusal names the node; the node's id is masked so the template holds on any run.
_PLATFORM_REFUSAL = "Cannot perform operation for instance id <node-id> of platform type Linux"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _seconds(ctx, cap_s: float) -> float:
    """At most ``cap_s``, leaving 30 s of the check's remaining time for its teardowns."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _wait_for(read, done, budget_s: float, what: str):
    """Re-read every 2 s until ``done(value)``; fail naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _legacy_document(ctx, ssm, plugin: str, properties: dict) -> str:
    """A schema 1.2 Command document running one ``plugin``; returns its name."""
    name = ctx.unique_name("sim2real-behav-plat-")
    content = {"schemaVersion": "1.2", "description": "One plugin on the node.",
               "runtimeConfig": {plugin: {"properties": [{"id": f"0.{plugin}", **properties}]}}}
    ssm.create_document(Name=name, DocumentType="Command", DocumentFormat="JSON",
                        Content=json.dumps(content), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    return name


def _node_profile(ctx, iam) -> str:
    """A role and instance profile that let the agent on the node register; returns the name."""
    name = ctx.unique_name("sim2real-behav-plat-node-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    labels = [{"Key": "sim2real", "Value": CHECK}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=labels)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=labels)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return name


def _delete_group(ec2, group_id: str) -> None:
    """Delete the group; a terminated node's interface can hold it briefly, so back off."""
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _closed_group(ctx, ec2, vpc_id: str) -> str:
    """A security group of the check's own with no inbound rule."""
    created = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-plat-sg-"),
        Description="No inbound rule; outbound only for the agent", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}])
    group_id = created["GroupId"]
    assert group_id.startswith("sg-"), f"CreateSecurityGroup returned GroupId {group_id!r}"
    ctx.on_cleanup(lambda: _delete_group(ec2, group_id))
    return group_id


def _terminate(ctx, ec2, node: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[node])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _wait_for(lambda: ec2.describe_instances(InstanceIds=[node])["Reservations"][0]["Instances"][0]
              ["State"]["Name"], lambda s: s == "terminated", _seconds(ctx, 400.0),
              f"node {node} terminated")


def _linux_node(ctx, ec2, ssm, profile: str) -> str:
    """Launch one Linux node in the run's network and return its id once it reads running."""
    net = ctx.network()
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]
    zones = [z for z in net.availability_zones if z in {o["Location"] for o in offers}]
    assert zones, f"no zone of the network offers {_NODE_TYPE}: {net.availability_zones!r}"
    group_id = _closed_group(ctx, ec2, net.vpc_id)
    image = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    request = dict(
        ImageId=image, InstanceType=_NODE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=net.subnets[zones[0]], SecurityGroupIds=[group_id],
        IamInstanceProfile={"Name": profile}, MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-plat-node-")}]}])
    # EC2 accepts a new instance profile only once IAM has propagated it.
    for attempt in range(10):
        try:
            launched = ec2.run_instances(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    node = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, node))
    assert node.startswith("i-") and len(node) == 19, f"RunInstances returned id {node!r}"
    return node


def _refusal(ctx, ssm, fn):
    """(code, message) of the refusal; an accepted entry is deleted and fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    for made in result.get("Successful", []):
        ctx.on_cleanup(_teardown(
            lambda aid=made["AssociationId"]: ssm.delete_association(AssociationId=aid),
            "AssociationDoesNotExist"))
    raise AssertionError(f"expected the entry to be refused, but the call answered {result!r}")


def _associations_of(ssm, document: str) -> list:
    pages = ssm.get_paginator("list_associations").paginate(
        AssociationFilterList=[{"key": "Name", "value": document}])
    return [a for page in pages for a in page["Associations"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """CreateAssociationBatch refuses a Windows-only document for a Linux managed node with
    UnsupportedPlatformType and creates no association; a Linux document for the same node is
    created and reads back bound to that node.
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    # aws:psModule runs only on Windows Server; the module path is local to the node.
    windows_doc = _legacy_document(ctx, ssm, "aws:psModule", {"source": "C:\\Modules\\Placeholder.zip"})
    linux_doc = _legacy_document(ctx, ssm, "aws:runShellScript", {"runCommand": ["echo ready"]})
    for name, has, lacks in ((windows_doc, "Windows", "Linux"), (linux_doc, "Linux", None)):
        doc = _wait_for(lambda n=name: ssm.describe_document(Name=n)["Document"],
                        lambda d: d["Status"] == "Active", _seconds(ctx, 60.0),
                        f"document {name} Active")
        platforms = doc["PlatformTypes"]
        assert has in platforms and lacks not in platforms, (
            f"document {name} reports PlatformTypes {platforms!r}; expected it to include "
            f"{has!r}" + (f" and exclude {lacks!r}" if lacks else ""))

    node = _linux_node(ctx, ec2, ssm, _node_profile(ctx, iam))
    seen = _wait_for(
        lambda: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [node]}])["InstanceInformationList"],
        lambda rows: bool(rows) and rows[0]["PingStatus"] == "Online", _seconds(ctx, 420.0),
        f"node {node} Online in Systems Manager")
    assert seen[0]["PlatformType"] == "Linux", (
        f"the node registered with PlatformType {seen[0]['PlatformType']!r}, expected 'Linux'")

    code, message = _refusal(ctx, ssm, lambda: ssm.create_association_batch(
        Entries=[{"Name": windows_doc, "InstanceId": node}]))
    masked = (message or "").replace(node, "<node-id>")
    assert (code, masked) == ("UnsupportedPlatformType", _PLATFORM_REFUSAL), (
        f"a Windows-only document for a Linux node gave ({code!r}, {masked!r}) with the node id "
        f"masked, expected ('UnsupportedPlatformType', {_PLATFORM_REFUSAL!r})")
    left_behind = _associations_of(ssm, windows_doc)
    assert left_behind == [], f"the refused entry left associations behind: {left_behind!r}"

    made = ssm.create_association_batch(Entries=[{"Name": linux_doc, "InstanceId": node}])
    for row in made.get("Successful", []):
        ctx.on_cleanup(_teardown(
            lambda aid=row["AssociationId"]: ssm.delete_association(AssociationId=aid),
            "AssociationDoesNotExist"))
    assert made.get("Failed") == [] and len(made.get("Successful", [])) == 1, (
        f"the Linux document for the same node was not created alone: {made!r}")
    association_id = made["Successful"][0]["AssociationId"]
    assert len(association_id) == 36 and association_id.count("-") == 4, (
        f"CreateAssociationBatch returned AssociationId {association_id!r}, not a UUID")
    stored = ssm.describe_association(AssociationId=association_id)["AssociationDescription"]
    assert (stored["Name"], stored.get("InstanceId")) == (linux_doc, node), (
        f"the association reads back as ({stored['Name']!r}, {stored.get('InstanceId')!r}), "
        f"expected the Linux document on the launched node")
    # The same listing that read nothing for the refused document finds the created one.
    listed = _wait_for(lambda: _associations_of(ssm, linux_doc), bool, _seconds(ctx, 60.0),
                       f"an association of document {linux_doc} listed")
    assert [(a.get("AssociationId"), a.get("InstanceId")) for a in listed] == [
        (association_id, node)], (
        f"ListAssociations for the Linux document returned {len(listed)} rows, "
        f"expected only the created association on the launched node")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
