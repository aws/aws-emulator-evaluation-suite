"""asglf-group-launch-under-disabled-key-blocked-until-key-enabled."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-group-launch-under-disabled-key-blocked-until-key-enabled"
GROUP = "environment-fidelity"
SERVICES = ["autoscaling", "ec2", "kms"]

_REASON = "Client.InvalidKMSKey.InvalidState"


@tags("axis:negative-delivery", "concern:negative-classes", "concern:e2e", "plane:control",
      "cap:c4")
def run(ctx) -> None:
    """A group whose launch template encrypts the root volume under a DISABLED customer key gets a
    Cancelled activity and no InService instance, EC2 terminating the attempt with state reason
    Client.InvalidKMSKey.InvalidState; re-enabling the key lets the same group reach InService."""
    kms = ctx.client("kms")
    asg = ctx.client("autoscaling")
    subnet = _network(ctx, "10.82.0.0/16")
    key = _key(ctx, "dis")
    lt = _launch_template(ctx, _template_data(ctx, key["Arn"]))
    name = _group_create(ctx, {"LaunchTemplateId": lt["LaunchTemplateId"], "Version": "1"}, subnet)
    ctx.on_cleanup(lambda: _drain(ctx, name))
    _grant_slr(ctx, key["KeyId"], _group(ctx, name)["ServiceLinkedRoleARN"])
    kms.disable_key(KeyId=key["KeyId"])
    state = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"the key must be Disabled before the launch, got {state!r}"

    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=1)
    act = _first_terminal_activity(ctx, name)
    assert act["StatusCode"] == "Cancelled", (
        f"a launch under a disabled key must end Cancelled, got {act['StatusCode']!r}: "
        f"{act.get('StatusMessage')!r}")
    in_service = [i for i in _group(ctx, name)["Instances"] if i["LifecycleState"] == "InService"]
    assert in_service == [], f"an instance reached InService under a disabled key: {in_service!r}"
    tried = _poll(lambda: [i for i in _group_instances_ec2(ctx, name)
                           if i["State"]["Name"] == "terminated"], bool, timeout_s=300,
                  description="EC2 records the attempted instance as terminated")
    reasons = sorted({(i.get("StateReason") or {}).get("Code") for i in tried})
    assert reasons == [_REASON], (
        f"the attempted instances' state reasons are {reasons!r}, expected [{_REASON!r}]")

    # Repair exactly one thing: the key state.
    _drain(ctx, name)
    kms.enable_key(KeyId=key["KeyId"])
    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=1)
    live = _poll(lambda: [i for i in _group(ctx, name)["Instances"]
                          if i["LifecycleState"] == "InService"], bool, timeout_s=420,
                 interval_s=10, description="the repaired group has an InService instance")
    assert len(live) == 1, f"the repaired group should hold exactly one instance: {live!r}"
    newest = _activities(ctx, name)[0]
    assert newest["StatusCode"] == "Successful", (
        f"the post-repair launch activity is {newest['StatusCode']!r}, expected 'Successful'")


_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TERMINAL_ACTIVITY = ("Successful", "Cancelled", "Failed")


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Bounded poll to an observable condition. RAISES on the deadline, never returns a miss."""
    deadline = time.monotonic() + timeout_s
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


def _network(ctx, cidr: str) -> str:
    """A VPC with one private subnet in an AZ offering t3.micro; returns the subnet id.

    No internet gateway and no NAT: the launches under test fail before the guest boots, and the
    positive controls only need EC2 to report the instance running, not to reach anything.
    """
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available AZ in {ctx.region!r} offers t3.micro: {sorted(offered)!r}"
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-asglf-")}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr.replace(".0.0/16", ".1.0/24"),
                            AvailabilityZone=zones[0])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _retry_dependency(fn, timeout_s: float = 300.0) -> None:
    """Retry a delete refused with DependencyViolation (an instance ENI still releasing)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(10)


def _key(ctx, label: str) -> dict:
    """A fresh symmetric customer key; its 7-day scheduled deletion is registered first."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=ctx.unique_name(f"sim2real-asglf-{label}-"),
                          Tags=[{"TagKey": "sim2real", "TagValue": "asglf"}])["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(
        KeyId=meta["KeyId"], PendingWindowInDays=7), "NotFoundException"))
    return meta


def _teardown(undo, *not_found: str):
    """``undo()``, where only the resource's own ``not_found`` codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template_data(ctx, key_ref, *, encrypted=True, instance_type="t3.micro") -> dict:
    """Launch template data: one encrypted root volume under a customer key (8 GiB gp3) and
    instance tags."""
    ami = ctx.client("ssm").get_parameter(Name=_AL2023_PARAM)["Parameter"]["Value"]
    ebs = {"VolumeSize": 8, "VolumeType": "gp3", "DeleteOnTermination": True}
    if encrypted is not None:
        ebs["Encrypted"] = encrypted
    if key_ref is not None:
        ebs["KmsKeyId"] = key_ref
    return {"ImageId": ami, "InstanceType": instance_type,
            "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": ebs}],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": "asglf"}]}]}


def _launch_template(ctx, data: dict) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asglf-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)[
        "LaunchTemplate"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(
        LaunchTemplateId=lt["LaunchTemplateId"]), "InvalidLaunchTemplateId.NotFound"))
    return lt


def _group_create(ctx, lt_spec: dict, subnet: str, *, max_size: int = 1) -> str:
    """A 0/max/0 group; its force-delete (waiting until the group is gone) is registered first."""
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-asglf-asg-")

    def _delete() -> None:
        # DeleteAutoScalingGroup has no not-found error in its model; ForceDelete still has to
        # wait out a scaling activity already in progress, so that alone is retried.
        deadline = time.monotonic() + 60
        while True:
            try:
                asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
                break
            except ClientError as exc:
                if (exc.response["Error"]["Code"] != "ScalingActivityInProgressFault"
                        or time.monotonic() > deadline):
                    raise
                time.sleep(5)
        _poll(lambda: asg.describe_auto_scaling_groups(
            AutoScalingGroupNames=[name])["AutoScalingGroups"], lambda g: g == [],
            timeout_s=600, interval_s=10, description=f"group {name} deleted")

    ctx.on_cleanup(_delete)
    asg.create_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, MaxSize=max_size,
                                  DesiredCapacity=0, LaunchTemplate=lt_spec,
                                  VPCZoneIdentifier=subnet)
    return name


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {groups!r}"
    return groups[0]


def _activities(ctx, name: str) -> list[dict]:
    return ctx.client("autoscaling").describe_scaling_activities(
        AutoScalingGroupName=name)["Activities"]


def _first_terminal_activity(ctx, name: str, *, timeout_s: float = 420.0) -> dict:
    """Poll until the group has an activity in a TERMINAL status code; return the newest one.

    PreInService/InProgress are transient and never asserted.
    """
    acts = _poll(lambda: [a for a in _activities(ctx, name)
                          if a["StatusCode"] in _TERMINAL_ACTIVITY],
                 bool, timeout_s=timeout_s, interval_s=8,
                 description=f"group {name} records a terminal scaling activity")
    return acts[0]


def _drain(ctx, name: str) -> None:
    """Min=Desired=0, then wait until the group lists no instance."""
    ctx.client("autoscaling").update_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)
    _poll(lambda: _group(ctx, name)["Instances"], lambda i: i == [], timeout_s=420,
          interval_s=10, description=f"group {name} drained")


def _group_instances_ec2(ctx, name: str) -> list[dict]:
    """Every instance EC2 attributes to the group by its launch tag, any state."""
    out: list[dict] = []
    for page in ctx.client("ec2").get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [name]}]):
        out.extend(i for r in page["Reservations"] for i in r["Instances"])
    return out


def _slr_key_policy(ctx, slr_arn: str) -> str:
    """The documented key policy that lets the Auto Scaling service-linked role use a customer key
    for encrypted volumes: the account-root default plus the two SLR statements."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "Root", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "AutoScalingUse", "Effect": "Allow", "Principal": {"AWS": slr_arn},
         "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                    "kms:DescribeKey"], "Resource": "*"},
        {"Sid": "AutoScalingGrants", "Effect": "Allow", "Principal": {"AWS": slr_arn},
         "Action": ["kms:CreateGrant"], "Resource": "*",
         "Condition": {"Bool": {"kms:GrantIsForAWSResource": True}}}]})


def _grant_slr(ctx, key_id: str, slr_arn: str) -> None:
    """PutKeyPolicy naming the SLR, retrying the one refusal a fresh role causes: KMS rejects a
    principal IAM has not yet propagated with MalformedPolicyDocumentException."""
    kms = ctx.client("kms")
    deadline = time.monotonic() + 120
    while True:
        try:
            kms.put_key_policy(KeyId=key_id, PolicyName="default",
                               Policy=_slr_key_policy(ctx, slr_arn))
            return
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "MalformedPolicyDocumentException"
                    or time.monotonic() > deadline):
                raise
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
