"""compute-resources-tags-stay-off-the-environment-tag-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'compute-resources-tags-stay-off-the-environment-tag-list'
GROUP = 'compute-environment-tags'
SERVICES = ['batch']

_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# What the container agent on a Batch instance calls; no instance is launched here.
_AGENT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "ecs:CreateCluster", "ecs:DeregisterContainerInstance", "ecs:DiscoverPollEndpoint",
            "ecs:Poll", "ecs:RegisterContainerInstance", "ecs:StartTelemetrySession",
            "ecs:Submit*", "ecr:GetAuthorizationToken", "logs:CreateLogStream", "logs:PutLogEvents",
        ],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the deadline passes."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} at the deadline")
        time.sleep(2)


def _environment(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _remove_environment(ctx, batch, name: str) -> None:
    """Disable, then delete the environment once settled, and wait until it no longer reads."""
    ce = _wait(ctx, lambda: _environment(batch, name),
               lambda c: c is None or c["status"] in ("VALID", "INVALID"), "environment settling", 300.0)
    if ce is None:
        return
    if ce["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _wait(ctx, lambda: _environment(batch, name),
              lambda c: c is None or c["status"] in ("VALID", "INVALID"), "environment disabling", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _wait(ctx, lambda: _environment(batch, name), lambda c: c is None, "environment deletion", 600.0)


def _instance_profile(ctx, iam, label: str) -> str:
    name = ctx.unique_name("sim2real-behav-cenode-")
    tag_list = [{"Key": "sim2real", "Value": label}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST), Tags=tag_list)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps(_AGENT_POLICY))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"), "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=tag_list)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    # fixed-wait: IAM exposes no state that says a new instance profile is visible to Batch.
    time.sleep(10)
    return arn


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags in computeResources.tags read back through DescribeComputeEnvironments but never appear
    in ListTagsForResource, which lists only the environment's own tags, before and after TagResource.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_ComputeResource.html
    """
    batch = ctx.client("batch")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-behav-")
    net = ctx.network()
    profile_arn = _instance_profile(ctx, iam, label)

    instance_tags = {"sim2real": label, "fleet-tier": "instances-only", "Name": "batch-node"}
    own_tags = {"sim2real": label, "owner-team": "environment-only"}
    name = ctx.unique_name("sim2real-behav-ce-")
    ctx.on_cleanup(lambda: _remove_environment(ctx, batch, name), holds_earlier=True)
    arn = batch.create_compute_environment(
        computeEnvironmentName=name,
        type="MANAGED",
        state="ENABLED",
        computeResources={
            "type": "EC2",
            "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 0,
            "desiredvCpus": 0,
            "maxvCpus": 2,
            "instanceTypes": ["c5.large"],
            "subnets": net.subnet_ids,
            "securityGroupIds": [net.security_group_id],
            "instanceRole": profile_arn,
            "tags": instance_tags,
        },
        tags=own_tags,
    )["computeEnvironmentArn"]
    assert arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{name}", (
        f"computeEnvironmentArn is not the environment ARN built from the region, account and name; "
        f"got {len(arn)} chars ending {arn[-40:]!r}"
    )

    ce = _wait(ctx, lambda: _environment(batch, name),
               lambda c: c is not None and c["status"] in ("VALID", "INVALID"), "environment validation", 300.0)
    assert ce["status"] == "VALID", f"environment status {ce['status']!r}: {ce.get('statusReason')!r}"
    assert ce["computeResources"].get("tags") == instance_tags, (
        f"computeResources.tags read back as {ce['computeResources'].get('tags')!r}"
    )
    assert ce.get("tags") == own_tags, f"the environment's own tags read back as {ce.get('tags')!r}"

    listed = _wait(ctx, lambda: batch.list_tags_for_resource(resourceArn=arn)["tags"],
                   lambda t: t == own_tags, "tag list after create", 60.0)
    assert listed == own_tags, (
        f"ListTagsForResource returned {listed!r}; expected only the environment's own tags {own_tags!r}"
    )

    batch.tag_resource(resourceArn=arn, tags={"review-stage": "audited"})
    grown = {**own_tags, "review-stage": "audited"}
    after = _wait(ctx, lambda: batch.list_tags_for_resource(resourceArn=arn)["tags"],
                  lambda t: t == grown, "tag list after TagResource", 60.0)
    assert "fleet-tier" not in after and "Name" not in after, (
        f"an instance-only tag key surfaced in the environment's tag list: {after!r}"
    )

    reread = _environment(batch, name)
    assert reread is not None, "the environment no longer reads after TagResource"
    assert reread["computeResources"].get("tags") == instance_tags, (
        f"TagResource changed computeResources.tags to {reread['computeResources'].get('tags')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
