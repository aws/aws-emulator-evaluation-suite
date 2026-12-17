"""compute-environment-tags-win-over-launch-template-tags-on-instances."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compute-environment-tags-win-over-launch-template-tags-on-instances"
GROUP = "tag-merge"
SERVICES = ["batch", "ec2"]

_INSTANCE_TYPE = "c5.large"
_CONTESTED = "tier"
_TEMPLATE_VALUE = "template-tier"
_ENVIRONMENT_VALUE = "environment-tier"
_TEMPLATE_ONLY = ("origin-template", "launch-template")
_ENVIRONMENT_ONLY = ("origin-environment", "compute-environment")
_ASSUME_EC2 = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}
# Calls the container agent on a Batch-managed instance makes to join its cluster.
_AGENT = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ecs:CreateCluster",
                "ecs:DeregisterContainerInstance",
                "ecs:DiscoverPollEndpoint",
                "ecs:Poll",
                "ecs:RegisterContainerInstance",
                "ecs:StartTelemetrySession",
                "ecs:Submit*",
                "ecs:UpdateContainerInstancesState",
            ],
            "Resource": "*",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, cap_s: float):
    """Poll ``read`` until ``done`` holds on its value; raise naming ``what`` when the cap runs out."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _environment(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _drop_environment(ctx, batch, name: str) -> None:
    """Disable, delete and wait until the compute environment and its instances are gone."""
    if _environment(batch, name) is None:
        return
    _until(ctx, lambda: _environment(batch, name),
           lambda ce: ce is None or ce["status"] not in ("CREATING", "UPDATING"),
           f"compute environment {name} to settle", 300.0)
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _until(ctx, lambda: _environment(batch, name),
           lambda ce: ce is None or (ce["state"] == "DISABLED" and ce["status"] in ("VALID", "INVALID")),
           f"compute environment {name} to disable", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _until(ctx, lambda: _environment(batch, name),
           lambda ce: ce is None or ce["status"] == "DELETED",
           f"compute environment {name} to delete", 480.0)


def _drop_group(ec2, group_id: str) -> None:
    """Delete the security group once the terminated instances release their interfaces."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _instance_profile(ctx, iam, tag_list) -> str:
    name = ctx.unique_name("sim2real-xsvc-node-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME_EC2), Tags=tag_list)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps(_AGENT))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"), "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=tag_list)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    # fixed-wait: IAM reports no point at which a new instance profile becomes usable by EC2.
    time.sleep(10)
    return arn


def _launched(ec2, label: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [label]},
                 {"Name": "instance-state-name", "Values": ["pending", "running"]}])
    return [i for page in pages for r in page["Reservations"] for i in r["Instances"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Instances a managed compute environment launches carry the union of its tags and its launch
    template's instance tags, and on a shared key the compute environment's value wins.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/launch-templates.html
    """
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-xsvc-")
    tag_list = [{"Key": "sim2real", "Value": label}]

    net = ctx.network()
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), Description="sim2real batch tag merge",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _drop_group(ec2, group_id))
    profile_arn = _instance_profile(ctx, iam, tag_list)

    template = ctx.unique_name("sim2real-xsvc-lt-")
    instance_tags = [{"Key": _CONTESTED, "Value": _TEMPLATE_VALUE},
                     {"Key": _TEMPLATE_ONLY[0], "Value": _TEMPLATE_ONLY[1]}]
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"TagSpecifications": [{"ResourceType": "instance", "Tags": instance_tags}]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag_list}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))

    environment_tags = {"sim2real": label, _CONTESTED: _ENVIRONMENT_VALUE, _ENVIRONMENT_ONLY[0]: _ENVIRONMENT_ONLY[1]}
    name = ctx.unique_name("sim2real-xsvc-ce-")
    ctx.on_cleanup(lambda: _drop_environment(ctx, batch, name))
    batch.create_compute_environment(
        computeEnvironmentName=name,
        type="MANAGED",
        state="ENABLED",
        computeResources={
            "type": "EC2",
            "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 2,
            "desiredvCpus": 2,
            "maxvCpus": 2,
            "instanceTypes": [_INSTANCE_TYPE],
            "subnets": net.subnet_ids,
            "securityGroupIds": [group_id],
            "instanceRole": profile_arn,
            "launchTemplate": {"launchTemplateName": template, "version": "$Latest"},
            "tags": environment_tags,
        },
        tags={"sim2real": label},
    )
    ce = _until(ctx, lambda: _environment(batch, name),
                lambda c: c is not None and c["status"] in ("VALID", "INVALID"), "compute environment validation", 300.0)
    assert ce["status"] == "VALID", f"compute environment status {ce['status']!r}, reason {ce.get('statusReason')!r}"
    assert ce["computeResources"]["tags"] == environment_tags, (
        f"compute environment tags read back as {ce['computeResources'].get('tags')!r}"
    )

    def tagged(instances):
        if len(instances) != 1:
            return False
        keys = {t["Key"] for t in instances[0].get("Tags", [])}
        return {_CONTESTED, _TEMPLATE_ONLY[0], _ENVIRONMENT_ONLY[0]} <= keys

    instances = _until(ctx, lambda: _launched(ec2, label), tagged, "one launched instance carrying both tag sets", 900.0)
    instance = instances[0]
    assert instance["InstanceType"] == _INSTANCE_TYPE, f"launched type {instance['InstanceType']!r}"
    got = {t["Key"]: t["Value"] for t in instance["Tags"]}
    assert got[_CONTESTED] == _ENVIRONMENT_VALUE, (
        f"shared key {_CONTESTED!r} is {got[_CONTESTED]!r} on the instance, expected the compute environment's "
        f"{_ENVIRONMENT_VALUE!r} over the launch template's {_TEMPLATE_VALUE!r}"
    )
    assert got[_TEMPLATE_ONLY[0]] == _TEMPLATE_ONLY[1], f"launch-template-only tag reads {got[_TEMPLATE_ONLY[0]]!r}"
    assert got[_ENVIRONMENT_ONLY[0]] == _ENVIRONMENT_ONLY[1], (
        f"compute-environment-only tag reads {got[_ENVIRONMENT_ONLY[0]]!r}"
    )
    assert got["sim2real"] == label, "the launched instance does not carry the run's sim2real tag value"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
