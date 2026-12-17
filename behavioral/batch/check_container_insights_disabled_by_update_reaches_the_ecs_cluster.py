"""container-insights-disabled-by-update-reaches-the-ecs-cluster."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "container-insights-disabled-by-update-reaches-the-ecs-cluster"
GROUP = "compute-environment"
SERVICES = ["batch", "ecs", "iam"]

_TAG = {"sim2real": "ce-insights"}
# What Batch does on the customer's behalf for a Fargate environment: run its ECS cluster and
# read the network it was given.
_ROLE_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["ecs:*"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["ec2:Describe*", "iam:GetRole", "logs:DescribeLogGroups",
                                   "logs:CreateLogGroup"], "Resource": "*"},
    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
     "Condition": {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}}},
]}


def _guarded(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _until(ctx, read, ok, what: str, cap_s: float = 400.0):
    """Re-read until ``ok`` holds, within the check's remaining time; raise with the last read."""
    left = ctx.time_left()
    end = time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30.0)))
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what} never held; last read {last!r}")
        time.sleep(2)


def _environment(batch, name: str) -> dict | None:
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _insights(ecs, cluster_arn: str) -> str | None:
    """The cluster's containerInsights setting value as ECS reports it."""
    clusters = ecs.describe_clusters(clusters=[cluster_arn], include=["SETTINGS"])["clusters"]
    assert clusters, f"ECS does not describe the environment's cluster ({len(clusters)} found)"
    return {s["name"]: s["value"] for s in clusters[0].get("settings", [])}.get("containerInsights")


def _service_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-ce-ins-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "batch.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="batch-fargate",
                        PolicyDocument=json.dumps(_ROLE_POLICY))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-fargate"),
                            "NoSuchEntity"))
    # IAM exposes no read that says a new role can be assumed yet.
    time.sleep(10)  # fixed-wait: IAM propagation of the new service role
    return arn


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating a compute environment's ecsSettings.containerInsights to DISABLED turns Container
    Insights off on the ECS cluster Batch runs for it, after it was on from creation.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/cloudwatch-container-insights-working.html
    """
    batch = ctx.client("batch")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()
    role_arn = _service_role(ctx, iam)
    name = ctx.unique_name("sim2real-ce-ins-")

    def drop() -> None:
        held = _environment(batch, name)
        if held is None:
            return
        if held["state"] != "DISABLED":
            batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
            _until(ctx, lambda: _environment(batch, name),
                   lambda c: c["status"] in ("VALID", "INVALID"), "the disabled environment settling")
        batch.delete_compute_environment(computeEnvironment=name)
        # The service role stays until the environment is gone.
        _until(ctx, lambda: _environment(batch, name), lambda c: c is None,
               "the environment leaving DescribeComputeEnvironments")

    batch.create_compute_environment(
        computeEnvironmentName=name, type="MANAGED", state="ENABLED", serviceRole=role_arn,
        ecsSettings={"containerInsights": "ENABLED"},
        computeResources={"type": "FARGATE", "maxvCpus": 1, "subnets": net.subnet_ids[:2],
                          "securityGroupIds": [net.security_group_id]},
        tags=dict(_TAG),
    )
    ctx.on_cleanup(drop)

    ce = _until(ctx, lambda: _environment(batch, name),
                lambda c: c is not None and c["status"] in ("VALID", "INVALID"),
                "the new environment settling")
    assert ce["status"] == "VALID", f"the environment settled {ce['status']!r}: {ce.get('statusReason')!r}"
    assert ce.get("ecsSettings") == {"containerInsights": "ENABLED"}, (
        f"the new environment reads ecsSettings {ce.get('ecsSettings')!r}"
    )
    cluster_arn = ce["ecsClusterArn"]
    assert re.fullmatch(rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:cluster/.+", cluster_arn), (
        f"the environment's ecsClusterArn is not an ECS cluster ARN in this account and Region "
        f"(length {len(cluster_arn)}, {cluster_arn.count(':')} colons)"
    )
    on = _until(ctx, lambda: _insights(ecs, cluster_arn), lambda v: v == "enabled",
                "Container Insights enabled on the environment's cluster")
    assert on == "enabled", f"the cluster's containerInsights reads {on!r}"

    batch.update_compute_environment(computeEnvironment=name,
                                     ecsSettings={"containerInsights": "DISABLED"})
    after = _until(ctx, lambda: _environment(batch, name),
                   lambda c: c["status"] in ("VALID", "INVALID")
                   and c.get("ecsSettings") == {"containerInsights": "DISABLED"},
                   "the updated environment settling with containerInsights DISABLED")
    assert (after["status"], after["state"]) == ("VALID", "ENABLED"), (
        f"the updated environment reads {after['status']!r}/{after['state']!r}: "
        f"{after.get('statusReason')!r}"
    )
    assert after["ecsClusterArn"] == cluster_arn, "the update moved the environment to another cluster"
    off = _until(ctx, lambda: _insights(ecs, cluster_arn), lambda v: v == "disabled",
                 "Container Insights disabled on the environment's cluster")
    assert off == "disabled", f"the cluster's containerInsights reads {off!r}"
    repeated = [_insights(ecs, cluster_arn) for _ in range(3)]
    assert repeated == ["disabled"] * 3, f"repeat reads of the setting returned {repeated!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
