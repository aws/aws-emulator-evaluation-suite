"""run-task-started-by-of-129-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-started-by-of-129-characters-rejected"
GROUP = "validation"
SERVICES = ["ecs"]

# Amazon Linux 2023 image published by AWS, pinned by digest.
_AL2023 = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_TAG = [{"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {result!r}")


def _task(ecs, cluster: str, arn: str) -> dict:
    tasks = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
    assert len(tasks) == 1, f"DescribeTasks returned {len(tasks)} tasks for one ARN"
    return tasks[0]


def _await_status(ctx, ecs, cluster: str, arn: str, want: str, budget_s: float) -> dict:
    """Poll the task until its lastStatus is ``want`` (or STOPPED), within the check's budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 20) if left else budget_s)
    while True:
        task = _task(ecs, cluster, arn)
        if task["lastStatus"] in (want, "STOPPED"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError(f"task stayed {task['lastStatus']!r}, never reached {want!r}")
        time.sleep(2)


def _stop_and_wait(ctx, ecs, cluster: str, arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=arn, reason="check finished")
    _await_status(ctx, ecs, cluster, arn, "STOPPED", 240)


def _listed(ecs, cluster: str, **filters) -> set[str]:
    arns: set[str] = set()
    for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, **filters):
        arns.update(page["taskArns"])
    return arns


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """RunTask runs a task whose startedBy is the documented maximum of 128 characters and
    lists it under that value, but refuses a 129-character startedBy and starts nothing.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RunTask.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ecs.create_cluster(clusterName=ctx.unique_name("sim2real-ecs-sb-"), tags=_TAG)[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecs-sb-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "worker", "image": _AL2023, "essential": True,
            "command": ["sh", "-c", "sleep 300"],
        }],
        tags=_TAG,
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_teardown(_drop_td, "ClientException"))

    launch = {
        "cluster": cluster,
        "taskDefinition": td_arn,
        "launchType": "FARGATE",
        "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": [net.subnet_ids[0]],
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED",
        }},
    }

    # Every character class the guide allows, padded to exactly 128.
    head = "Job_run/Batch-7"
    at_limit = head + "a" * (128 - len(head))
    over = at_limit + "b"
    assert len(at_limit) == 128 and len(over) == 129

    started = ecs.run_task(startedBy=at_limit, **launch)
    arns = [t["taskArn"] for t in started["tasks"]]
    for arn in arns:
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_and_wait(ctx, ecs, cluster, a),
                                 "InvalidParameterException"))
    assert started["failures"] == [], f"RunTask reported failures: {started['failures']!r}"
    assert len(arns) == 1, f"RunTask started {len(arns)} tasks, expected 1"
    task_arn = arns[0]

    task = _await_status(ctx, ecs, cluster, task_arn, "RUNNING", 300)
    assert task["lastStatus"] == "RUNNING", (
        f"the task stopped instead of running: {task.get('stoppedReason')!r}"
    )
    assert task["startedBy"] == at_limit, (
        f"DescribeTasks startedBy was {task.get('startedBy')!r}, expected the 128-character value"
    )
    by_value = _listed(ecs, cluster, startedBy=at_limit)
    assert by_value == {task_arn}, (
        f"ListTasks(startedBy=<128 chars>) returned {len(by_value)} task(s), expected only the one"
    )

    refused = {}

    def _over_limit():
        refused["resp"] = ecs.run_task(startedBy=over, **launch)
        return refused["resp"]

    try:
        got = _refusal(_over_limit)
    finally:
        for t in refused.get("resp", {}).get("tasks", []):
            _stop_and_wait(ctx, ecs, cluster, t["taskArn"])
    assert got == ("InvalidParameterException", "startedBy longer than 128."), (
        f"a 129-character startedBy gave {got!r}"
    )

    in_cluster = _listed(ecs, cluster)
    assert in_cluster == {task_arn}, (
        f"after the refusal the cluster lists {len(in_cluster)} running task(s), expected only 1"
    )

    _stop_and_wait(ctx, ecs, cluster, task_arn)
    final = _task(ecs, cluster, task_arn)
    assert final["lastStatus"] == "STOPPED", f"task ended {final['lastStatus']!r}, expected STOPPED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
