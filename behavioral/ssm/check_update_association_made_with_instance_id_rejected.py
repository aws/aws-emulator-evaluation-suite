"""update-association-made-with-instance-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-association-made-with-instance-id-rejected"
GROUP = "state-manager"
SERVICES = ["ssm"]

_NODE_WAIT_S = 600
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_NODE_TYPE = "t4g.nano"
_CORE_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{17}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SCHEDULE = "rate(1 day)"
_READ_WAIT_S = 60


def _cap(ctx, ceiling_s: float) -> float:
    remaining = ctx.time_left()
    return ceiling_s if remaining is None else max(5.0, min(ceiling_s, remaining - 45.0))


def _tolerating(fn, *absent_codes: str):
    """Run ``fn`` as a cleanup; only ``absent_codes`` mean there was nothing left to delete."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _refused(fn):
    """(HTTP status, code, message) AWS refused ``fn`` with; success fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Code"), exc.response["Error"].get("Message", ""))
    raise AssertionError(f"expected a refusal, got {reply!r}")


def _command_document(ctx, ssm, schema: str) -> str:
    name = ctx.unique_name("sim2real-behav-upd-doc-")
    if schema == "1.2":
        body = {"schemaVersion": "1.2", "description": "Prints a line.", "runtimeConfig": {
            "aws:runShellScript": {"properties": [
                {"id": "0.aws:runShellScript", "runCommand": ["echo update-probe"]}]}}}
    else:
        body = {"schemaVersion": "2.2", "description": "Prints a line.", "mainSteps": [
            {"action": "aws:runShellScript", "name": "printIt",
             "inputs": {"runCommand": ["echo update-probe"]}}]}
    ssm.create_document(Name=name, Content=json.dumps(body), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_tolerating(lambda: ssm.delete_document(Name=name, Force=True),
                               "InvalidDocument"))
    return name


def _node_role(ctx, iam) -> str:
    """Role and instance profile of one name that let the agent register the node."""
    name = ctx.unique_name("sim2real-behav-updnode-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    marks = [{"Key": "sim2real", "Value": CHECK}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust, Tags=marks)
    ctx.on_cleanup(_tolerating(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY_ARN)
    ctx.on_cleanup(_tolerating(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY_ARN), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=marks)
    ctx.on_cleanup(_tolerating(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_tolerating(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    return name


def _remove_group(ec2, group_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            # The terminated node's interface can hold the group for a short while.
            if code != "DependencyViolation" or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 15))


def _end_node(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + budget_s
    while True:
        rows = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = rows[0]["Instances"][0]["State"]["Name"] if rows else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"node still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _online_node(ctx, ec2, ssm, profile: str) -> str:
    net = ctx.network()
    marks = [{"Key": "sim2real", "Value": CHECK}]
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-updnode-sg-"),
        Description="No inbound rule", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}])["GroupId"]
    ctx.on_cleanup(lambda: _remove_group(ec2, group_id, _cap(ctx, 240.0)))

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    usable = [z for z in net.availability_zones if z in offered]
    assert usable, f"{_NODE_TYPE} is offered in none of the network's zones: {sorted(offered)!r}"
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    for attempt in range(10):
        try:
            launched = ec2.run_instances(
                ImageId=image, InstanceType=_NODE_TYPE, MinCount=1, MaxCount=1,
                SubnetId=net.subnets[usable[0]], SecurityGroupIds=[group_id],
                IamInstanceProfile={"Name": profile}, MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": marks}])
            break
        except ClientError as exc:
            # A new instance profile is refused until IAM propagation completes.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _end_node(ec2, instance_id, _cap(ctx, 400.0)))
    assert _INSTANCE_ID.match(instance_id), f"instance id {instance_id!r}"

    deadline = time.monotonic() + _cap(ctx, _NODE_WAIT_S)
    while True:
        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        if info and info[0]["PingStatus"] == "Online":
            return instance_id
        assert time.monotonic() < deadline, f"the node did not come Online: {info!r}"
        time.sleep(2)


def _own_association(ctx, ssm, created: dict) -> str:
    assert created["Failed"] == [] and len(created["Successful"]) == 1, (
        f"CreateAssociationBatch answered {created!r}")
    association_id = created["Successful"][0]["AssociationId"]
    ctx.on_cleanup(_tolerating(lambda: ssm.delete_association(AssociationId=association_id),
                               "AssociationDoesNotExist"))
    assert _UUID.match(association_id), f"association id {association_id!r}"
    return association_id


def _first_run_done(ssm, association_id: str, wait_s: float) -> None:
    """Poll until the new association's first run reads Success; a Failed run fails the check."""
    deadline = time.monotonic() + wait_s
    while True:
        overview = ssm.describe_association(
            AssociationId=association_id)["AssociationDescription"].get("Overview", {})
        if overview.get("Status") == "Success":
            return
        assert overview.get("Status") != "Failed", f"the association's first run failed: {overview!r}"
        assert time.monotonic() < deadline, f"the association's first run never ended: {overview!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """UpdateAssociation refuses an association created with InstanceId with InvalidUpdate and
    leaves it at version 1; the same update of a Targets association is applied."""
    ssm = ctx.client("ssm")
    legacy_doc = _command_document(ctx, ssm, "1.2")
    current_doc = _command_document(ctx, ssm, "2.2")
    node = _online_node(ctx, ctx.client("ec2"), ssm, _node_role(ctx, ctx.client("iam")))

    by_instance = _own_association(ctx, ssm, ssm.create_association_batch(
        Entries=[{"Name": legacy_doc, "InstanceId": node}]))
    refusal = _refused(lambda: ssm.update_association(
        AssociationId=by_instance, ScheduleExpression=_SCHEDULE))
    assert refusal == (400, "InvalidUpdate",
                       "Update not supported for the association that was created with instance id."), (
        f"updating the InstanceId association answered {refusal!r}")

    kept = ssm.describe_association(AssociationId=by_instance)["AssociationDescription"]
    assert (kept["AssociationVersion"], kept.get("ScheduleExpression")) == ("1", None), (
        f"the refused update changed the association: {kept!r}")

    # A tag no node carries keeps the neighbour association from running anywhere.
    no_node = [{"Key": "tag:sim2real-target", "Values": [ctx.unique_name("sim2real-none-")]}]
    by_targets = _own_association(ctx, ssm, ssm.create_association_batch(
        Entries=[{"Name": current_doc, "Targets": no_node}]))
    # An update sent while the first run is still being created can be acknowledged and lost.
    _first_run_done(ssm, by_targets, _cap(ctx, _READ_WAIT_S))
    applied = ssm.update_association(AssociationId=by_targets, ScheduleExpression=_SCHEDULE)
    assert applied["AssociationDescription"]["AssociationVersion"] == "2", (
        f"the accepted update answered {applied['AssociationDescription']!r}")
    deadline = time.monotonic() + _cap(ctx, _READ_WAIT_S)
    while True:
        reread = ssm.describe_association(AssociationId=by_targets)["AssociationDescription"]
        if reread.get("ScheduleExpression") == _SCHEDULE:
            break
        assert time.monotonic() < deadline, f"the accepted update never read back: {reread!r}"
        time.sleep(2)
    assert reread["AssociationVersion"] == "2", (
        f"DescribeAssociation after the accepted update read {reread!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
