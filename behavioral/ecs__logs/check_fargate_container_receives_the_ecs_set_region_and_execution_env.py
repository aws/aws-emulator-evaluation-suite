"""fargate-container-receives-the-ecs-set-region-and-execution-env."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-container-receives-the-ecs-set-region-and-execution-env"
GROUP = "container-environment"
SERVICES = ["ecs", "logs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023-minimal"
_PREFIX = "app"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float = 5.0):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not met within {timeout_s}s; last value: {last!r}")
        time.sleep(interval_s)


def _stop_and_wait(ecs, cluster: str, task_arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=task_arn, reason="cleanup")
    _poll_until(lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"],
                lambda rows: not rows or rows[0]["lastStatus"] == "STOPPED", timeout_s=300.0)


def _messages(logs, group: str, stream: str) -> list[str]:
    try:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True)["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["message"] for e in events]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Fargate container sees AWS_EXECUTION_ENV=AWS_ECS_FARGATE and AWS_REGION and
    AWS_DEFAULT_REGION set to the task's Region without declaring them, so SDKs find their Region.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-environment-variables.html
    """
    ecs = ctx.client("ecs")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-ecs-envset-")

    logs.create_log_group(logGroupName=f"/{name}")
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=f"/{name}"), "ResourceNotFoundException"))
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                "Principal": {"Service": "ecs-tasks.amazonaws.com"}}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="exec", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="exec"), "NoSuchEntity"))
    # fixed-wait: IAM trust propagation exposes no condition to poll; the settle is not graded
    time.sleep(10)

    ecs.create_cluster(clusterName=name)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=name, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256", memory="512",
        executionRoleArn=role,
        containerDefinitions=[{
            "name": "app", "image": _IMAGE, "essential": True,
            "command": ["sh", "-c", 'echo "EXEC=$AWS_EXECUTION_ENV"; echo "REGION=$AWS_REGION"; '
                                    'echo "DEFAULT=$AWS_DEFAULT_REGION"; echo "DONE"; sleep 5'],
            "logConfiguration": {"logDriver": "awslogs", "options": {
                "awslogs-group": f"/{name}", "awslogs-region": ctx.region, "awslogs-stream-prefix": _PREFIX}},
        }],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: (ecs.deregister_task_definition(taskDefinition=td_arn),
                            ecs.delete_task_definitions(taskDefinitions=[td_arn])))

    resp = ecs.run_task(cluster=name, taskDefinition=td_arn, launchType="FARGATE", networkConfiguration={
        "awsvpcConfiguration": {"subnets": net.subnet_ids[:1], "securityGroups": [net.security_group_id],
                                "assignPublicIp": "ENABLED"}})
    assert not resp.get("failures"), f"RunTask failures: {resp.get('failures')!r}"
    task_arn = resp["tasks"][0]["taskArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_and_wait(ecs, name, task_arn), "InvalidParameterException"))

    task = _poll_until(lambda: ecs.describe_tasks(cluster=name, tasks=[task_arn])["tasks"][0],
                       lambda t: t["lastStatus"] == "STOPPED", timeout_s=420.0)
    assert task["containers"][0].get("exitCode") == 0, (
        f"container exitCode {task['containers'][0].get('exitCode')!r}, stoppedReason {task.get('stoppedReason')!r}"
    )
    stream = f"{_PREFIX}/app/{task_arn.rsplit('/', 1)[-1]}"
    lines = _poll_until(lambda: _messages(logs, f"/{name}", stream), lambda ms: "DONE" in ms, timeout_s=180.0)
    want = ["EXEC=AWS_ECS_FARGATE", f"REGION={ctx.region}", f"DEFAULT={ctx.region}"]
    got = [line for line in lines if line.split("=", 1)[0] in ("EXEC", "REGION", "DEFAULT")]
    assert got == want, f"the container saw {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
