"""update-compute-environment-unsets-launch-template-overrides."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-compute-environment-unsets-launch-template-overrides"
GROUP = "launch-templates"
SERVICES = ["batch"]

_TYPES = ["m5.large", "c5.large"]
_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}
_AGENT_ACTIONS = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance", "ecs:DiscoverPollEndpoint",
            "ecs:Poll", "ecs:StartTelemetrySession", "ecs:Submit*", "ecs:UpdateContainerInstancesState",
            "ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
            "logs:CreateLogStream", "logs:PutLogEvents",
        ],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, ready, what: str, cap_s: float):
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 45.0))
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out on {what}; last read {value!r}")
        time.sleep(2)


def _ce(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _settled(ctx, batch, name: str, what: str) -> dict:
    return _poll(ctx, lambda: _ce(batch, name),
                 lambda e: e is not None and e["status"] in ("VALID", "INVALID"), what, 600.0)


def _delete_ce(ctx, batch, name: str) -> None:
    """Disable, delete and wait until the environment reads DELETED or no longer describes."""
    if _ce(batch, name) is None:
        return
    env = _poll(ctx, lambda: _ce(batch, name),
                lambda e: e is None or e["status"] not in ("CREATING", "UPDATING"), f"{name} settling", 600.0)
    if env is not None and env["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _poll(ctx, lambda: _ce(batch, name),
              lambda e: e is None or (e["state"] == "DISABLED" and e["status"] in ("VALID", "INVALID")),
              f"{name} disabling", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _poll(ctx, lambda: _ce(batch, name), lambda e: e is None or e["status"] == "DELETED", f"{name} deletion", 480.0)


def _profile(ctx, iam, label: str) -> str:
    """An instance profile for the environment's instances, holding an inline container-agent policy."""
    name = ctx.unique_name("sim2real-ltov-role-")
    marks = [{"Key": "sim2real", "Value": label}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST), Tags=marks)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps(_AGENT_ACTIONS))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"), "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=marks)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
                             "NoSuchEntity"))
    # fixed-wait: no IAM read reports when EC2 can resolve a newly created instance profile.
    time.sleep(10)
    return arn


def _template(ctx, ec2, label: str, role: str) -> str:
    name = ctx.unique_name(f"sim2real-ltov-{role}-")
    marks = [{"Key": "sim2real", "Value": label}]
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"TagSpecifications": [{"ResourceType": "instance", "Tags": marks}]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=name),
                             "InvalidLaunchTemplateName.NotFoundException"))
    return name


def _overrides(env: dict) -> list:
    spec = env["computeResources"].get("launchTemplate") or {}
    return [(o.get("launchTemplateName"), sorted(o.get("targetInstanceTypes") or [])) for o in spec.get("overrides") or []]


def _update(ctx, batch, name: str, launch_template: dict, expect: list, what: str) -> dict:
    """Apply the update, then read until the environment is INVALID or VALID with ``expect`` as overrides."""
    batch.update_compute_environment(computeEnvironment=name, computeResources={"launchTemplate": launch_template})
    # The update applies asynchronously: the status can still read VALID before it turns UPDATING.
    return _poll(ctx, lambda: _ce(batch, name),
                 lambda e: e["status"] == "INVALID" or (e["status"] == "VALID" and _overrides(e) == expect),
                 what, 600.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateComputeEnvironment unsets every launch template override when its launchTemplate passes an
    empty overrides list, and again when it omits overrides, while the default template stays in place.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_LaunchTemplateSpecification.html
    Reference: https://docs.aws.amazon.com/batch/latest/userguide/launch-templates.html
    """
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-ltov-")
    net = ctx.network()
    profile_arn = _profile(ctx, iam, label)
    default_lt = _template(ctx, ec2, label, "base")
    special_lt = _template(ctx, ec2, label, "c5")
    with_override = {
        "launchTemplateName": default_lt, "version": "$Latest",
        "overrides": [{"launchTemplateName": special_lt, "version": "$Latest", "targetInstanceTypes": ["c5.large"]}],
    }

    name = ctx.unique_name("sim2real-ltov-ce-")
    ctx.on_cleanup(lambda: _delete_ce(ctx, batch, name))
    batch.create_compute_environment(
        computeEnvironmentName=name, type="MANAGED", state="ENABLED",
        computeResources={
            "type": "EC2", "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 0, "maxvCpus": 2, "instanceTypes": _TYPES,
            "subnets": net.subnet_ids, "securityGroupIds": [net.security_group_id],
            "instanceRole": profile_arn, "launchTemplate": with_override, "tags": {"sim2real": label},
        },
        tags={"sim2real": label},
    )
    env = _settled(ctx, batch, name, "creation")
    assert env["status"] == "VALID", f"environment settled {env['status']!r}: {env.get('statusReason')!r}"
    assert _overrides(env) == [(special_lt, ["c5.large"])], f"created environment holds overrides {_overrides(env)!r}"

    env = _update(ctx, batch, name, {"launchTemplateName": default_lt, "version": "$Latest", "overrides": []},
                  [], "the empty-list update")
    assert env["status"] == "VALID", f"after the empty-list update: {env['status']!r} {env.get('statusReason')!r}"
    assert _overrides(env) == [], f"an empty overrides list left {_overrides(env)!r}"
    assert env["computeResources"]["launchTemplate"]["launchTemplateName"] == default_lt, (
        f"the default template became {env['computeResources']['launchTemplate']!r}"
    )

    env = _update(ctx, batch, name, with_override, [(special_lt, ["c5.large"])], "restoring the override")
    assert env["status"] == "VALID", f"after restoring the override: {env['status']!r} {env.get('statusReason')!r}"
    assert _overrides(env) == [(special_lt, ["c5.large"])], f"the restored override reads {_overrides(env)!r}"

    env = _update(ctx, batch, name, {"launchTemplateName": default_lt, "version": "$Latest"},
                  [], "the update omitting overrides")
    assert env["status"] == "VALID", f"after omitting overrides: {env['status']!r} {env.get('statusReason')!r}"
    assert _overrides(env) == [], f"omitting overrides left {_overrides(env)!r}"
    assert env["computeResources"]["instanceTypes"] == _TYPES, (
        f"the instance types became {env['computeResources']['instanceTypes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
