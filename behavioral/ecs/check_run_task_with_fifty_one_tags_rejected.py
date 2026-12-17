"""run-task-with-fifty-one-tags-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-with-fifty-one-tags-rejected"
GROUP = "validation"
SERVICES = ["ecs"]

# Amazon Linux 2023 image published by AWS, pinned by digest.
_AL2023 = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_OWNER = {"key": "sim2real", "value": CHECK}


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: swallow only ``not_found`` codes, raise every other failure."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _error_of(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; raises itself when ``fn`` succeeds."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected RunTask to refuse, it returned {resp!r}")


def _one_task(ecs, cluster: str, arn: str, **kw) -> dict:
    rows = ecs.describe_tasks(cluster=cluster, tasks=[arn], **kw)["tasks"]
    assert len(rows) == 1, f"DescribeTasks returned {len(rows)} rows for one task"
    return rows[0]


def _wait_for(ctx, ecs, cluster: str, arn: str, status: str, budget_s: float) -> dict:
    """Poll until lastStatus is ``status`` or STOPPED, within budget and the time left."""
    left = ctx.time_left()
    end = time.monotonic() + (min(budget_s, left - 20) if left else budget_s)
    while True:
        row = _one_task(ecs, cluster, arn)
        if row["lastStatus"] in (status, "STOPPED"):
            return row
        if time.monotonic() > end:
            raise AssertionError(f"task {row['lastStatus']!r} after {budget_s}s, wanted {status!r}")
        time.sleep(2)


def _end_task(ctx, ecs, cluster: str, arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=arn, reason="done")
    _wait_for(ctx, ecs, cluster, arn, "STOPPED", 240)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A task launched with the documented maximum of 50 tags carries all 50, while RunTask with
    51 tags is refused and launches no second task.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RunTask.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ecs.create_cluster(clusterName=ctx.unique_name("sim2real-ecs-tg-"), tags=[_OWNER])[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-ecs-tg-td-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "idle", "image": _AL2023, "essential": True,
            "command": ["sh", "-c", "sleep 300"],
        }],
        tags=[_OWNER],
    )["taskDefinition"]["taskDefinitionArn"]

    def _remove_td(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_teardown(_remove_td, "ClientException"))

    request = {
        "cluster": cluster,
        "taskDefinition": td_arn,
        "launchType": "FARGATE",
        "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": [net.subnet_ids[0]],
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED",
        }},
    }
    fifty = [_OWNER] + [{"key": f"label-{i:02d}", "value": f"v{i}"} for i in range(1, 50)]
    fifty_one = fifty + [{"key": "label-50", "value": "v50"}]
    assert len(fifty) == 50 and len(fifty_one) == 51

    resp = ecs.run_task(tags=fifty, **request)
    arns = [t["taskArn"] for t in resp["tasks"]]
    for arn in arns:
        ctx.on_cleanup(_teardown(lambda a=arn: _end_task(ctx, ecs, cluster, a),
                                 "ClusterNotFoundException"))
    assert resp["failures"] == [], f"RunTask reported failures: {resp['failures']!r}"
    assert len(arns) == 1, f"RunTask started {len(arns)} tasks, expected 1"
    task_arn = arns[0]

    row = _wait_for(ctx, ecs, cluster, task_arn, "RUNNING", 300)
    assert row["lastStatus"] == "RUNNING", f"the task stopped: {row.get('stoppedReason')!r}"
    want = {t["key"]: t["value"] for t in fifty}
    listed = ecs.list_tags_for_resource(resourceArn=task_arn)["tags"]
    have = {t["key"]: t["value"] for t in listed}
    assert have == want, (
        f"ListTagsForResource holds {len(have)} tags; missing {sorted(set(want) - set(have))!r},"
        f" extra {sorted(set(have) - set(want))!r}"
    )

    second = {}

    def _launch_51():
        second["resp"] = ecs.run_task(tags=fifty_one, **request)
        return second["resp"]

    try:
        got = _error_of(_launch_51)
    finally:
        for t in second.get("resp", {}).get("tasks", []):
            _end_task(ctx, ecs, cluster, t["taskArn"])
    assert got == ("ClientException", "Tag Limit Exceeded."), (
        f"RunTask with 51 tags gave {got!r}"
    )

    live = set()
    for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster):
        live.update(page["taskArns"])
    assert live == {task_arn}, f"the cluster runs {len(live)} task(s) after the refusal, expected 1"

    _end_task(ctx, ecs, cluster, task_arn)
    assert _one_task(ecs, cluster, task_arn)["lastStatus"] == "STOPPED", "task did not stop"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
