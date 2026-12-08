"""create-association-windows-only-document-on-linux-node-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-association-windows-only-document-on-linux-node-rejected"
GROUP = "state-manager"
SERVICES = ["ssm"]

_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_NODE_TYPE = "t4g.nano"
_NODE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_NODE_ID_SHAPE = re.compile(r"^i-[0-9a-f]{8,17}$")
# The refusal names the node between these two fixed parts.
_REFUSAL_HEAD = "Cannot perform operation for instance id "
_REFUSAL_TAIL = " of platform type Linux"
_ASSOC_ID_SHAPE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# The InstanceId form of CreateAssociation takes schema 1.2 documents; aws:applications installs an
# .msi package, a plugin only Windows nodes run.
_WINDOWS_DOC = {
    "schemaVersion": "1.2",
    "description": "Installs an msi package from a local path.",
    "runtimeConfig": {"aws:applications": {"properties": [
        {"id": "0.aws:applications", "action": "Install", "source": "C:\\absent\\package.msi"}]}},
}
_LINUX_DOC = {
    "schemaVersion": "1.2",
    "description": "Prints the kernel release of the node.",
    "runtimeConfig": {"aws:runShellScript": {"properties": [
        {"id": "0.aws:runShellScript", "runCommand": ["uname -r"]}]}},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 150.0))


def _cleanup_budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(90.0, min(cap_s, left - 10.0))


def _association_refusal(ctx, ssm, **request) -> tuple[str, str]:
    """``(code, message)`` CreateAssociation refuses with; an accepted one is deleted and raises."""
    try:
        made = ssm.create_association(**request)["AssociationDescription"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    held = made["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_association(AssociationId=held),
                             "AssociationDoesNotExist"))
    raise AssertionError(f"expected a refusal, but the association was created: {made!r}")


def _profile(ctx, iam, tag) -> str:
    """An instance profile whose role lets the node's agent register with Systems Manager."""
    name = ctx.unique_name("sim2real-behav-upt-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_NODE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_NODE_POLICY), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=tag)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return name


def _closed_group(ctx, ec2, vpc_id: str, tag) -> str:
    """A security group of the check's own with no inbound rule."""
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-upt-"), VpcId=vpc_id,
        Description="sim2real node without inbound access",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group),
                             "InvalidGroup.NotFound"))
    return group


def _terminate_and_wait(ec2, node: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[node])
    deadline = time.monotonic() + budget_s
    while True:
        rows = ec2.describe_instances(InstanceIds=[node])["Reservations"]
        state = rows[0]["Instances"][0]["State"]["Name"] if rows else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"node {node} is still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _launch(ctx, ec2, ssm, profile: str, group: str, tag) -> str:
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_NODE_TYPE}; offered: {sorted(offered)!r}"
    image = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    spec = dict(
        ImageId=image, InstanceType=_NODE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=net.subnets[zones[0]], SecurityGroupIds=[group],
        IamInstanceProfile={"Name": profile}, MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": tag}],
    )
    # EC2 accepts a new instance profile only once IAM has propagated it.
    for attempt in range(8):
        try:
            node = ec2.run_instances(**spec)["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(
        lambda held=node: _terminate_and_wait(ec2, held, _cleanup_budget_s(ctx, 300.0)))
    assert _NODE_ID_SHAPE.match(node), f"RunInstances returned an id of unexpected shape: {node!r}"
    return node


def _wait_managed(ctx, ssm, node: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 420.0)
    while True:
        rows = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [node]}])["InstanceInformationList"]
        if rows and rows[0]["PingStatus"] == "Online":
            return rows[0]
        assert time.monotonic() < deadline, (
            f"node never registered Online; last read {rows!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """CreateAssociation refuses a Windows-only document for a Linux managed node with
    UnsupportedPlatformType and stores no association, while a Linux document associates with it.
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    windows_doc = ctx.unique_name("sim2real-behav-upt-win-")
    ssm.create_document(Name=windows_doc, DocumentType="Command", DocumentFormat="JSON",
                        Content=json.dumps(_WINDOWS_DOC), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=windows_doc), "InvalidDocument"))
    linux_doc = ctx.unique_name("sim2real-behav-upt-lnx-")
    ssm.create_document(Name=linux_doc, DocumentType="Command", DocumentFormat="JSON",
                        Content=json.dumps(_LINUX_DOC), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=linux_doc), "InvalidDocument"))

    win_platforms = ssm.describe_document(Name=windows_doc)["Document"]["PlatformTypes"]
    assert win_platforms == ["Windows"], (
        f"a document of aws:applications alone lists platforms {win_platforms!r}, "
        "expected ['Windows']")

    profile = _profile(ctx, iam, tag)
    group = _closed_group(ctx, ec2, ctx.network().vpc_id, tag)
    node = _launch(ctx, ec2, ssm, profile, group, tag)
    info = _wait_managed(ctx, ssm, node)
    assert info["PlatformType"] == "Linux", (
        f"the Amazon Linux node registered as {info['PlatformType']!r}, expected 'Linux'")

    code, message = _association_refusal(ctx, ssm, Name=windows_doc, InstanceId=node)
    assert code == "UnsupportedPlatformType", (
        f"a Windows-only document for a Linux node gave code {code!r}")
    assert message.startswith(_REFUSAL_HEAD) and message.endswith(_REFUSAL_TAIL), (
        f"a Windows-only document for a Linux node gave a message off the template: {message!r}")
    named = message[len(_REFUSAL_HEAD):-len(_REFUSAL_TAIL)]
    assert _NODE_ID_SHAPE.match(named), (
        f"the refusal names a node id of unexpected shape: {named!r}")

    created = ssm.create_association(Name=linux_doc, InstanceId=node)["AssociationDescription"]
    assoc_id = created["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_association(AssociationId=assoc_id),
                             "AssociationDoesNotExist"))
    assert _ASSOC_ID_SHAPE.match(assoc_id), f"AssociationId has an unexpected shape: {assoc_id!r}"

    for name, expected in ((linux_doc, [assoc_id]), (windows_doc, [])):
        listed = ssm.list_associations(
            AssociationFilterList=[{"key": "Name", "value": name}])["Associations"]
        ids = [a["AssociationId"] for a in listed]
        assert ids == expected, f"associations of {name} list {ids!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
