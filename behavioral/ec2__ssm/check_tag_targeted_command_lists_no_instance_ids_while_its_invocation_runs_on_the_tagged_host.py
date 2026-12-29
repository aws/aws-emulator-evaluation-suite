"""tag-targeted-command-lists-no-instance-ids-while-its-invocation-runs-on-the-tagged-host."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-targeted-command-lists-no-instance-ids-while-its-invocation-runs-on-the-tagged-host"
GROUP = "run-command"
SERVICES = ["ec2", "ssm"]

_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_HOST_TYPE = "t3.micro"
_DONE = {"Success", "Failed", "Cancelled", "TimedOut", "Undeliverable", "Terminated"}
_COMMAND_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")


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


def _deadline(ctx, cap_s: float) -> float:
    """A monotonic deadline cap_s away, kept inside what the runner has left."""
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _wait_for(read, done, deadline: float, what: str):
    """Read until ``done(value)`` holds; raise naming the last value once the deadline passes."""
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the host and wait until EC2 reports it terminated, so its profile can go."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    stop_at = time.monotonic() + 300
    while time.monotonic() < stop_at:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        states = {i["State"]["Name"] for r in found for i in r["Instances"]}
        if states <= {"terminated"}:
            return
        time.sleep(2)
    raise AssertionError(f"host {instance_id} was still not terminated after 300 s")


def _zone_for_host(ec2, zones):
    """The first shared-network zone that is available and offers the host type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_HOST_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    fit = [z for z in zones if z in offered and z in up]
    assert fit, f"no shared-network zone offers {_HOST_TYPE}: zones {list(zones)!r}"
    return fit[0]


def _managed_host(ctx, ec2, iam, ssm, host_tags):
    """One Amazon Linux 2023 host under its own SSM instance profile, Online in Systems Manager."""
    name = ctx.unique_name("sim2real-xsvc-host-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": name}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": name}])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))

    net = ctx.network()
    zone = _zone_for_host(ec2, net.availability_zones)
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    labels = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}] + host_tags
    spec = [{"ResourceType": kind, "Tags": labels} for kind in ("instance", "volume")]
    launched = None
    for attempt in range(10):
        try:
            launched = ec2.run_instances(
                ImageId=image, InstanceType=_HOST_TYPE, MinCount=1, MaxCount=1,
                SubnetId=net.subnets[zone], IamInstanceProfile={"Name": name},
                MetadataOptions={"HttpTokens": "required"}, TagSpecifications=spec,
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new instance profile reaches EC2 a few seconds after IAM creates it.
            if err["Code"] != "InvalidParameterValue" or "instance profile" not in err["Message"].lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda i=instance_id: _terminate(ec2, i))
    assert _INSTANCE_ID.fullmatch(instance_id), f"RunInstances returned id of shape {instance_id!r}"

    def _ping():
        found = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        return found[0]["PingStatus"] if found else None

    _wait_for(_ping, lambda s: s == "Online", _deadline(ctx, 480),
              "the host's agent registering Online")
    return instance_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A command sent by tag Targets lists no InstanceIds, yet its invocation runs on the one
    host carrying that tag; the same command sent by InstanceIds lists that host instead.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/send-commands-multiple.html
    """
    ec2, iam, ssm = ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")
    tag_key = "sim2real-xsvc-fleet"
    tag_value = ctx.unique_name("sim2real-xsvc-run-")
    host = _managed_host(ctx, ec2, iam, ssm, [{"Key": tag_key, "Value": tag_value}])

    marker = f"targeted-{tag_value}"
    targets = [{"Key": f"tag:{tag_key}", "Values": [tag_value]}]
    sent = ssm.send_command(
        Targets=targets, DocumentName="AWS-RunShellScript", TimeoutSeconds=600,
        Parameters={"commands": [f"echo {marker}"]}, Comment=tag_value[:100],
    )["Command"]
    command_id = sent["CommandId"]
    assert _COMMAND_ID.fullmatch(command_id), f"CommandId has shape {command_id!r}"
    assert sent["InstanceIds"] == [], f"a tag-targeted command listed InstanceIds {sent['InstanceIds']!r}"
    assert sent["Targets"] == targets, f"the command echoed Targets {sent['Targets']!r}, sent {targets!r}"

    def _invocations():
        pages = ssm.get_paginator("list_command_invocations").paginate(
            CommandId=command_id, Details=True)
        return [inv for page in pages for inv in page["CommandInvocations"]]

    ran = _wait_for(_invocations, lambda invs: bool(invs) and all(i["Status"] in _DONE for i in invs),
                    _deadline(ctx, 300), "the tag-targeted command finishing on its host")
    assert [i["InstanceId"] for i in ran] == [host], (
        f"the tag reached {len(ran)} invocation(s), expected exactly the tagged host")
    assert ran[0]["Status"] == "Success", f"the invocation ended {ran[0]['Status']!r}"
    output = ran[0]["CommandPlugins"][0]["Output"].strip()
    assert output == marker, f"the host printed {output!r}, expected {marker!r}"

    listed = _wait_for(
        lambda: ssm.list_commands(CommandId=command_id)["Commands"],
        lambda cmds: len(cmds) == 1 and cmds[0]["Status"] == "Success",
        _deadline(ctx, 120), "ListCommands reporting the command Success")[0]
    assert listed["InstanceIds"] == [], (
        f"after it ran, the command lists InstanceIds {listed['InstanceIds']!r}, expected []")
    assert (listed["TargetCount"], listed["CompletedCount"]) == (1, 1), (
        f"TargetCount/CompletedCount were {listed['TargetCount']}/{listed['CompletedCount']}, expected 1/1")

    direct = ssm.send_command(
        InstanceIds=[host], DocumentName="AWS-RunShellScript", TimeoutSeconds=600,
        Parameters={"commands": [f"echo direct-{tag_value}"]},
    )["Command"]
    assert direct["InstanceIds"] == [host], (
        f"a command sent by InstanceIds listed {len(direct['InstanceIds'])} id(s), expected the host")
    assert direct["Targets"] == [], f"a command sent by InstanceIds echoed Targets {direct['Targets']!r}"
    direct_ran = _wait_for(
        lambda: ssm.list_command_invocations(CommandId=direct["CommandId"])["CommandInvocations"],
        lambda invs: bool(invs) and invs[0]["Status"] in _DONE, _deadline(ctx, 300),
        "the InstanceIds command finishing")
    assert [(i["InstanceId"], i["Status"]) for i in direct_ran] == [(host, "Success")], (
        f"the InstanceIds command ended {[i['Status'] for i in direct_ran]!r} on {len(direct_ran)} host(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
