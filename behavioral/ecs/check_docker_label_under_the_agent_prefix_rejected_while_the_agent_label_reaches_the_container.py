"""docker-label-under-the-agent-prefix-rejected-while-the-agent-label-reaches-the-container."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "docker-label-under-the-agent-prefix-rejected-while-the-agent-label-reaches-the-container"
GROUP = "task-metadata"
SERVICES = ["ecs"]

# amazonlinux 2023, an AWS-published image, pinned by digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_TAG = {"key": "sim2real", "value": "docker-label-agent-prefix"}
_RESERVED_KEY = "com.amazonaws.ecs.cluster"
_OWN_KEY = "example.ecs.cluster"
# The container's exit codes: one success value, one per missing label.
_PASS = 41
_NO_ANSWER = 9
_AGENT_LABEL_WRONG = 12
_OWN_LABEL_WRONG = 13
_STOP_BUDGET_S = 480


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the registration was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *missing: str):
    """Wrap ``undo`` so that only the named not-found codes are taken as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _family_revisions(ecs, family: str) -> list[str]:
    """Every revision ARN of ``family``, active or not, across pages."""
    arns: list[str] = []
    for status in ("ACTIVE", "INACTIVE"):
        pages = ecs.get_paginator("list_task_definitions").paginate(
            familyPrefix=family, status=status)
        arns += [a for page in pages for a in page["taskDefinitionArns"]
                 if a.rsplit("/", 1)[-1].rsplit(":", 1)[0] == family]
    return arns


def _metadata_script(cluster_arn: str, own_value: str) -> str:
    """Shell reading the container metadata and exiting with the code for what it holds."""
    return (
        f'body=$(curl -sf "$ECS_CONTAINER_METADATA_URI_V4" | tr -d " \\n\\t") || exit {_NO_ANSWER}; '
        f"printf '%s' \"$body\" | grep -qF '\"{_RESERVED_KEY}\":\"{cluster_arn}\"' "
        f"|| exit {_AGENT_LABEL_WRONG}; "
        f"printf '%s' \"$body\" | grep -qF '\"{_OWN_KEY}\":\"{own_value}\"' "
        f"|| exit {_OWN_LABEL_WRONG}; "
        f"exit {_PASS}"
    )


def _until_stopped(ecs, cluster: str, task_arn: str, limit_s: float) -> dict:
    """Describe the task, backing off from 2 s, until STOPPED; raise naming the last status."""
    stop_at = time.monotonic() + limit_s
    delay = 2.0
    while True:
        seen = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        if seen["lastStatus"] == "STOPPED":
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(
                f"task still {seen['lastStatus']!r} after {limit_s:.0f}s "
                f"(stoppedReason {seen.get('stoppedReason')!r})"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _remove_group(ec2, group_id: str) -> None:
    """Delete the group; while a stopped task's interface is still detaching, back off and retry."""
    delay = 2.0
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
        time.sleep(delay)
        delay = min(delay * 2.0, 60.0)


def _retire(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A dockerLabels key under the com.amazonaws.ecs agent prefix is refused and stores no revision;
    the agent writes that key itself, so a running container reads its cluster's ARN under it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    family = ctx.unique_name("sim2real-behav-agentlbl-")
    own_value = ctx.unique_name("tenant-")

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-agentlbl-"),
        Description="sim2real egress for a task reading its metadata endpoint",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": _TAG["value"]}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda gid=sg: _remove_group(ec2, gid))

    cluster_name = ctx.unique_name("sim2real-behav-agentlbl-")
    cluster_arn = ecs.create_cluster(clusterName=cluster_name, tags=[_TAG])["cluster"]["clusterArn"]
    ctx.on_cleanup(_gone_ok(lambda c=cluster_name: ecs.delete_cluster(cluster=c),
                            "ClusterNotFoundException"))

    def _register(labels: dict) -> dict:
        return ecs.register_task_definition(
            family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
            cpu="256", memory="512", tags=[_TAG],
            containerDefinitions=[{
                "name": "reader", "image": _IMAGE, "essential": True, "dockerLabels": labels,
                "entryPoint": ["sh", "-c"], "command": [_metadata_script(cluster_arn, own_value)],
            }],
        )

    got = _refusal(lambda: _register({_RESERVED_KEY: own_value}))
    assert got == ("ClientException",
                   f"Docker label key {_RESERVED_KEY} must not start with Amazon ECS Agent prefix "
                   "com.amazonaws.ecs"), f"refusal of the agent-prefixed label key: {got!r}"
    assert _family_revisions(ecs, family) == [], (
        f"the refused registration left revisions: {_family_revisions(ecs, family)!r}"
    )

    accepted = _register({_OWN_KEY: own_value})["taskDefinition"]
    ctx.on_cleanup(lambda arn=accepted["taskDefinitionArn"]: _retire(ecs, arn))
    assert accepted["revision"] == 1, (
        f"the first accepted registration became revision {accepted['revision']!r}, expected 1"
    )

    launched = ecs.run_task(
        cluster=cluster_name, taskDefinition=accepted["taskDefinitionArn"], launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": net.subnet_ids[:1], "securityGroups": [sg], "assignPublicIp": "ENABLED"}},
        tags=[_TAG],
    )
    assert launched["failures"] == [] and len(launched["tasks"]) == 1, (
        f"RunTask failures {launched['failures']!r}, {len(launched['tasks'])} task(s) started"
    )
    task_arn = launched["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda arn=task_arn: _until_stopped(ecs, cluster_name, arn, 300))

    remaining = ctx.time_left()
    limit = _STOP_BUDGET_S if remaining is None else max(30.0, min(_STOP_BUDGET_S, remaining - 60))
    final = _until_stopped(ecs, cluster_name, task_arn, limit)
    code = final["containers"][0].get("exitCode")
    assert code == _PASS, (
        f"reader exited {code!r}, expected {_PASS}: {_AGENT_LABEL_WRONG} means the agent label did "
        f"not carry the cluster ARN, {_OWN_LABEL_WRONG} the own label was missing, {_NO_ANSWER} no "
        f"metadata answer; stoppedReason {final.get('stoppedReason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
