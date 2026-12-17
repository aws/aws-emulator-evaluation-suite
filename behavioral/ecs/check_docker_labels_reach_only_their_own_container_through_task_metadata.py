"""docker-labels-reach-only-their-own-container-through-task-metadata."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "docker-labels-reach-only-their-own-container-through-task-metadata"
GROUP = "task-metadata"
SERVICES = ["ecs"]

# amazonlinux 2023, an AWS-published image, pinned by digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_TAG = {"key": "sim2real", "value": "docker-labels-metadata"}
_LABEL_KEY = "example.ledger.shard"
# Exit codes the containers report; any other value means the metadata read went wrong.
_OK = 37
_NO_METADATA = 6
_WRONG_CUSTOM_LABEL = 3
_WRONG_FAMILY_LABEL = 4
_WRONG_NAME_LABEL = 5
_TASK_BUDGET_S = 480


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own ``not_found`` codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _probe_script(family: str, container: str, label_value: str | None) -> str:
    """Shell that reads this container's metadata and exits with a code naming what it found."""
    want_custom = f'"{_LABEL_KEY}":"{label_value}"' if label_value else f'"{_LABEL_KEY}":'
    custom_test = (f"echo \"$m\" | grep -qF '{want_custom}' || exit {_WRONG_CUSTOM_LABEL}; "
                   if label_value else
                   f"echo \"$m\" | grep -qF '{want_custom}' && exit {_WRONG_CUSTOM_LABEL}; ")
    return (
        f'm=$(curl -sf "$ECS_CONTAINER_METADATA_URI_V4" | tr -d " \\n\\t") || exit {_NO_METADATA}; '
        + custom_test
        + f"echo \"$m\" | grep -qF '\"com.amazonaws.ecs.task-definition-family\":\"{family}\"' "
        f"|| exit {_WRONG_FAMILY_LABEL}; "
        f"echo \"$m\" | grep -qF '\"com.amazonaws.ecs.container-name\":\"{container}\"' "
        f"|| exit {_WRONG_NAME_LABEL}; "
        f"exit {_OK}"
    )


def _wait_stopped(ecs, cluster: str, task_arn: str, budget_s: float) -> dict:
    """Read the task, backing off from 2 s, until it is STOPPED; raise with the last read."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        if task["lastStatus"] == "STOPPED":
            return task
        if time.monotonic() > deadline:
            raise AssertionError(
                f"task did not reach STOPPED within {budget_s:.0f}s; last status "
                f"{task['lastStatus']!r}, stoppedReason {task.get('stoppedReason')!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_group_when_free(ec2, group_id: str) -> None:
    """Delete the security group, waiting with backoff while a task's interface still holds it."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2.0, 60.0)


def _drop_task_definition(ecs, arn: str) -> None:
    """Deregister the revision, then delete it."""
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A container's dockerLabels appear in its own task metadata endpoint answer beside the labels
    ECS adds, and a sibling container in the same task sees ECS's labels but not that label.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-metadata-endpoint-v4-fargate.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    family = ctx.unique_name("sim2real-behav-lbl-")
    label_value = ctx.unique_name("shard-")

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-lbl-"),
        Description="sim2real task egress for the metadata label read",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": _TAG["value"]}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda gid=group_id: _delete_group_when_free(ec2, gid))

    cluster = ctx.unique_name("sim2real-behav-lbl-")
    ecs.create_cluster(clusterName=cluster, tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c),
                             "ClusterNotFoundException"))

    registered = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[
            {"name": "peer", "image": _IMAGE, "essential": False,
             "entryPoint": ["sh", "-c"], "command": [_probe_script(family, "peer", None)]},
            {"name": "labelled", "image": _IMAGE, "essential": True,
             "dockerLabels": {_LABEL_KEY: label_value},
             "dependsOn": [{"containerName": "peer", "condition": "COMPLETE"}],
             "entryPoint": ["sh", "-c"], "command": [_probe_script(family, "labelled", label_value)]},
        ],
        tags=[_TAG],
    )
    td_arn = registered["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda arn=td_arn: _drop_task_definition(ecs, arn))

    stored = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
    by_name = {c["name"]: c for c in stored["containerDefinitions"]}
    assert by_name["labelled"].get("dockerLabels") == {_LABEL_KEY: label_value}, (
        f"stored dockerLabels of the labelled container: {by_name['labelled'].get('dockerLabels')!r}"
    )

    started = ecs.run_task(
        cluster=cluster,
        taskDefinition=td_arn,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": net.subnet_ids[:1], "securityGroups": [group_id],
            "assignPublicIp": "ENABLED"}},
        tags=[_TAG],
    )
    assert started["failures"] == [] and len(started["tasks"]) == 1, (
        f"RunTask failures {started['failures']!r}, tasks started {len(started['tasks'])}"
    )
    task_arn = started["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda arn=task_arn: _wait_stopped(ecs, cluster, arn, 300))

    left = ctx.time_left()
    budget = _TASK_BUDGET_S if left is None else max(30.0, min(_TASK_BUDGET_S, left - 60))
    task = _wait_stopped(ecs, cluster, task_arn, budget)
    exits = {c["name"]: c.get("exitCode") for c in task["containers"]}
    assert exits.get("peer") == _OK, (
        f"the unlabelled sibling exited {exits.get('peer')!r}, expected {_OK} (ECS labels present, "
        f"{_LABEL_KEY!r} absent); stoppedReason {task.get('stoppedReason')!r}"
    )
    assert exits.get("labelled") == _OK, (
        f"the labelled container exited {exits.get('labelled')!r}, expected {_OK} (its own label "
        f"and ECS labels present); stoppedReason {task.get('stoppedReason')!r}"
    )
    assert task.get("stopCode") == "EssentialContainerExited", (
        f"stopCode {task.get('stopCode')!r}, expected 'EssentialContainerExited'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
