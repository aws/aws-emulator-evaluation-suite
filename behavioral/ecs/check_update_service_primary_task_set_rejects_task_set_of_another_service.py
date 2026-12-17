"""update-service-primary-task-set-rejects-task-set-of-another-service."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-primary-task-set-rejects-task-set-of-another-service"
GROUP = "task-sets"
SERVICES = ["ecs"]

# AWS-published base image pinned by digest; both services keep a desired count of 0, so it is never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAG = [{"key": "sim2real", "value": CHECK}]


def _swallow_gone(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _drop_service(ecs, cluster: str, service: str) -> None:
    ecs.delete_service(cluster=cluster, service=service, force=True)
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _status_of(ecs, cluster: str, service: str, task_set: str) -> str:
    found = ecs.describe_task_sets(cluster=cluster, service=service, taskSets=[task_set])["taskSets"]
    assert len(found) == 1, f"DescribeTaskSets found {len(found)} task sets for one id"
    return found[0]["status"]


def _await_status(ecs, cluster: str, service: str, task_set: str, want: str, budget_s: float) -> None:
    stop = time.monotonic() + budget_s
    while True:
        now = _status_of(ecs, cluster, service, task_set)
        if now == want:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"the task set stayed {now!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateServicePrimaryTaskSet refuses a task set that belongs to a sibling service in the same
    cluster and promotes neither task set, while naming the service's own task set promotes it."""
    ecs = ctx.client("ecs")
    net = ctx.network()
    network = {
        "awsvpcConfiguration": {
            "subnets": list(net.subnet_ids[:1]),
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "DISABLED",
        }
    }

    family = ctx.unique_name("sim2real-tsprim-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{"name": "noop", "image": _IMAGE, "essential": True, "command": ["true"]}],
        tags=_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td_arn: ecs.delete_task_definitions(taskDefinitions=[a]))
    ctx.on_cleanup(lambda a=td_arn: ecs.deregister_task_definition(taskDefinition=a))

    cluster = ctx.unique_name("sim2real-tsprim-cl-")
    ecs.create_cluster(clusterName=cluster, tags=_TAG)
    ctx.on_cleanup(_swallow_gone(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    owned = {}
    for role in ("home", "sibling"):
        svc = ctx.unique_name(f"sim2real-tsprim-{role}-")
        ecs.create_service(
            cluster=cluster, serviceName=svc, desiredCount=0, deploymentController={"type": "EXTERNAL"}, tags=_TAG
        )
        ctx.on_cleanup(lambda s=svc: _drop_service(ecs, cluster, s))
        ts_id = ecs.create_task_set(
            cluster=cluster,
            service=svc,
            taskDefinition=td_arn,
            launchType="FARGATE",
            networkConfiguration=network,
            scale={"value": 100.0, "unit": "PERCENT"},
            tags=_TAG,
        )["taskSet"]["id"]
        ctx.on_cleanup(
            _swallow_gone(
                lambda s=svc, i=ts_id: ecs.delete_task_set(cluster=cluster, service=s, taskSet=i, force=True),
                "TaskSetNotFoundException",
                "ServiceNotFoundException",
            )
        )
        owned[role] = (svc, ts_id)

    home, home_ts = owned["home"]
    sibling, sibling_ts = owned["sibling"]

    code, message = _refusal(
        lambda: ecs.update_service_primary_task_set(cluster=cluster, service=home, primaryTaskSet=sibling_ts)
    )
    # The message names the refused task set and the service asked; both are replaced by fixed
    # placeholders so the expected wording carries no value from this run.
    got = (code, (message or "").replace(sibling_ts, "<task-set-id>").replace(home, "<service-name>"))
    assert got == (
        "TaskSetNotFoundException",
        "Unable to find task set with id <task-set-id> on service <service-name>.",
    ), f"naming a sibling service's task set was refused with {got!r}"

    after = (_status_of(ecs, cluster, home, home_ts), _status_of(ecs, cluster, sibling, sibling_ts))
    assert after == ("ACTIVE", "ACTIVE"), (
        f"after the refusal the home and sibling task sets read {after!r}, expected both still ACTIVE"
    )

    promoted = ecs.update_service_primary_task_set(cluster=cluster, service=home, primaryTaskSet=home_ts)["taskSet"]
    assert promoted["id"] == home_ts, "UpdateServicePrimaryTaskSet answered for a different task set"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, left - 60.0))
    _await_status(ecs, cluster, home, home_ts, "PRIMARY", budget)
    assert _status_of(ecs, cluster, sibling, sibling_ts) == "ACTIVE", (
        "promoting the home service's task set changed the sibling service's task set"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
