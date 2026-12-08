"""create-association-batch-same-node-twice-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-association-batch-same-node-twice-rejected"
GROUP = "state-manager"
SERVICES = ["ssm"]

_NODE_WAIT_S = 600
_LIST_WAIT_S = 120
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_NODE_TYPE = "t4g.nano"
_CORE_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{17}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _left(ctx, cap_s: float) -> float:
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(5.0, min(cap_s, remaining - 45.0))


def _undo(fn, *gone_codes: str):
    """A cleanup that runs ``fn`` and treats only the listed codes as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn):
    """(HTTP status, code, message) of the refusal; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err.get("Code"), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _legacy_document(ctx, ssm) -> str:
    """A schema 1.2 Command document, the form an InstanceId association accepts."""
    name = ctx.unique_name("sim2real-behav-legacy-doc-")
    body = {
        "schemaVersion": "1.2",
        "description": "Writes one line to standard output.",
        "runtimeConfig": {"aws:runShellScript": {"properties": [
            {"id": "0.aws:runShellScript", "runCommand": ["echo node-association"]}]}},
    }
    ssm.create_document(Name=name, Content=json.dumps(body), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: ssm.delete_document(Name=name, Force=True),
                         "InvalidDocument"))
    return name


def _instance_profile(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-dupnode-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    labels = [{"Key": "sim2real", "Value": CHECK}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=labels)
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY_ARN)
    ctx.on_cleanup(_undo(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY_ARN),
                         "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=labels)
    ctx.on_cleanup(_undo(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                         "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_undo(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    return name


def _drop_group(ec2, group_id: str, budget_s: float) -> None:
    """Delete the group once the terminated node's interface has released it."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 15))


def _terminate_node(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + budget_s
    while True:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"node still {state!r} after {budget_s:.0f}s of terminating")
        time.sleep(2)


def _launch_managed_node(ctx, ec2, ssm, profile: str) -> str:
    """One node in its own no-inbound security group, Online in Systems Manager."""
    net = ctx.network()
    labels = [{"Key": "sim2real", "Value": CHECK}]
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-dupnode-sg-"),
        Description="Managed node with no inbound rule", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}])["GroupId"]
    ctx.on_cleanup(lambda: _drop_group(ec2, group_id, _left(ctx, 240.0)))

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_NODE_TYPE}: {sorted(offered)!r}"
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    request = dict(
        ImageId=image, InstanceType=_NODE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=net.subnets[zones[0]], SecurityGroupIds=[group_id],
        IamInstanceProfile={"Name": profile}, MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": labels}])
    # EC2 refuses a fresh instance profile until IAM has propagated it.
    for attempt in range(10):
        try:
            reservation = ec2.run_instances(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    instance_id = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_node(ec2, instance_id, _left(ctx, 400.0)))
    assert _INSTANCE_ID.match(instance_id), f"RunInstances returned id {instance_id!r}"

    deadline = time.monotonic() + _left(ctx, _NODE_WAIT_S)
    while True:
        rows = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        if rows and rows[0]["PingStatus"] == "Online":
            return instance_id
        assert time.monotonic() < deadline, f"node never reported Online: {rows!r}"
        time.sleep(2)


def _associations_for(ssm, instance_id: str) -> list:
    found, token = [], None
    while True:
        page = ssm.list_associations(
            AssociationFilterList=[{"key": "InstanceId", "value": instance_id}],
            **({"NextToken": token} if token else {}))
        found.extend(page.get("Associations", []))
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """CreateAssociationBatch refuses a request whose entries name one managed node twice with
    DuplicateInstanceId and creates nothing for it; one entry naming that node succeeds."""
    ssm = ctx.client("ssm")
    document = _legacy_document(ctx, ssm)
    node = _launch_managed_node(ctx, ctx.client("ec2"), ssm, _instance_profile(ctx, ctx.client("iam")))

    entry = {"Name": document, "InstanceId": node}
    refused = _refusal(lambda: ssm.create_association_batch(Entries=[entry, dict(entry)]))
    assert refused == (400, "DuplicateInstanceId", ""), (
        f"two entries for one node answered {refused!r}")

    created = ssm.create_association_batch(Entries=[entry])
    for made in created["Successful"]:
        ctx.on_cleanup(_undo(lambda aid=made["AssociationId"]: ssm.delete_association(
            AssociationId=aid), "AssociationDoesNotExist"))
    assert created["Failed"] == [], f"the single entry failed: {created['Failed']!r}"
    assert len(created["Successful"]) == 1, f"one entry produced {created['Successful']!r}"
    association_id = created["Successful"][0]["AssociationId"]
    assert _UUID.match(association_id), f"association id {association_id!r}"

    described = ssm.describe_association(AssociationId=association_id)["AssociationDescription"]
    assert (described["Name"], described.get("InstanceId")) == (document, node), (
        f"DescribeAssociation read back {described!r}")

    deadline = time.monotonic() + _left(ctx, _LIST_WAIT_S)
    while True:
        listed = [a["AssociationId"] for a in _associations_for(ssm, node)
                  if a.get("Name") == document]
        if association_id in listed:
            break
        assert time.monotonic() < deadline, (
            f"ListAssociations for the node never listed the accepted association: {listed!r}")
        time.sleep(2)
    # Once the accepted association lists, a fresh read must hold nothing else for this document
    # and node: the refused batch left no association behind.
    settled = [a["AssociationId"] for a in _associations_for(ssm, node)
               if a.get("Name") == document]
    assert settled == [association_id], (
        f"beside the accepted association the node lists {len(settled) - 1} more for the document")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
