"""run-task-client-token-of-65-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-client-token-of-65-characters-rejected"
GROUP = "validation"
SERVICES = ["ecs"]

# Amazon Linux 2023 image published by AWS, pinned by digest.
_AL2023 = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_MARK = [{"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """Cleanup that tolerates only the resource's not-found codes."""

    def inner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return inner


def _rejection(fn) -> tuple[str, str]:
    """Return the refusal ``fn`` hits as (code, message); a success is an assertion failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where a refusal was expected: {answer!r}")


def _read(ecs, cluster: str, arn: str) -> dict:
    got = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
    assert len(got) == 1, f"DescribeTasks gave {len(got)} entries for one ARN"
    return got[0]


def _poll(ctx, ecs, cluster: str, arn: str, target: str, budget_s: float) -> dict:
    """Read until the task's lastStatus is ``target`` or STOPPED, bounded by the budget."""
    left = ctx.time_left()
    stop_at = time.monotonic() + (min(budget_s, left - 20) if left else budget_s)
    while True:
        cur = _read(ecs, cluster, arn)
        if cur["lastStatus"] in (target, "STOPPED"):
            return cur
        if time.monotonic() > stop_at:
            raise AssertionError(f"task is {cur['lastStatus']!r}, did not reach {target!r}")
        time.sleep(2)


def _finish(ctx, ecs, cluster: str, arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=arn, reason="finished")
    _poll(ctx, ecs, cluster, arn, "STOPPED", 240)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A 64-character clientToken of printable ASCII launches a task and a retry with it returns
    that same task; a 65-character token is refused and starts nothing.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RunTask.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ecs.create_cluster(clusterName=ctx.unique_name("sim2real-ecs-ct-"), tags=_MARK)[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-ecs-ct-td-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "hold", "image": _AL2023, "essential": True,
            "command": ["sh", "-c", "sleep 300"],
        }],
        tags=_MARK,
    )["taskDefinition"]["taskDefinitionArn"]

    def _unregister(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_teardown(_unregister, "ClientException"))

    call = {
        "cluster": cluster,
        "taskDefinition": td_arn,
        "launchType": "FARGATE",
        "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": [net.subnet_ids[0]],
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED",
        }},
    }
    # Unique per run, with punctuation from both ends of the allowed 33-126 range.
    stem = "!~" + ctx.unique_name("tok-")
    token = (stem + "#" * 64)[:64]
    too_long = token + "x"
    assert len(token) == 64 and len(too_long) == 65

    first = ecs.run_task(clientToken=token, **call)
    arns = [t["taskArn"] for t in first["tasks"]]
    for arn in arns:
        ctx.on_cleanup(_teardown(lambda a=arn: _finish(ctx, ecs, cluster, a),
                                 "ClusterNotFoundException"))
    assert first["failures"] == [], f"RunTask reported failures: {first['failures']!r}"
    assert len(arns) == 1, f"RunTask started {len(arns)} tasks, expected 1"
    task_arn = arns[0]

    state = _poll(ctx, ecs, cluster, task_arn, "RUNNING", 300)
    assert state["lastStatus"] == "RUNNING", f"the task stopped: {state.get('stoppedReason')!r}"

    again = ecs.run_task(clientToken=token, **call)
    again_arns = [t["taskArn"] for t in again["tasks"]]
    for arn in set(again_arns) - {task_arn}:
        ctx.on_cleanup(_teardown(lambda a=arn: _finish(ctx, ecs, cluster, a),
                                 "ClusterNotFoundException"))
    assert again_arns == [task_arn], (
        f"a retry with the same 64-character token returned {len(again_arns)} task(s),"
        f" {'the original' if task_arn in again_arns else 'not the original'}"
    )

    extra = {}

    def _with_65():
        extra["resp"] = ecs.run_task(clientToken=too_long, **call)
        return extra["resp"]

    try:
        got = _rejection(_with_65)
    finally:
        for t in extra.get("resp", {}).get("tasks", []):
            _finish(ctx, ecs, cluster, t["taskArn"])
    assert got == ("InvalidParameterException",
                   "Client Token must have length less than or equal to 64"), (
        f"a 65-character clientToken gave {got!r}"
    )

    live = set()
    for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster):
        live.update(page["taskArns"])
    assert live == {task_arn}, f"{len(live)} task(s) run after the refusal, expected only 1"

    _finish(ctx, ecs, cluster, task_arn)
    assert _read(ecs, cluster, task_arn)["lastStatus"] == "STOPPED", "the task did not stop"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
