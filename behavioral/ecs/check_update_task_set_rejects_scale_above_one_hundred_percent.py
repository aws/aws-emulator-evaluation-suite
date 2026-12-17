"""update-task-set-rejects-scale-above-one-hundred-percent."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-task-set-rejects-scale-above-one-hundred-percent"
GROUP = "task-sets"
SERVICES = ["ecs"]

# AWS-published base image pinned by digest; the service's desired count stays 0, so it is never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAG = [{"key": "sim2real", "value": CHECK}]
_CEILING = 100.0


def _tolerate_absent(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _code_and_message(fn) -> tuple:
    """The (code, message) of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was expected to be refused but returned {reply!r}")


def _remove_service(ecs, cluster: str, service: str) -> None:
    ecs.delete_service(cluster=cluster, service=service, force=True)
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _scale_of(ecs, cluster: str, service: str, task_set: str) -> dict:
    found = ecs.describe_task_sets(cluster=cluster, service=service, taskSets=[task_set])["taskSets"]
    assert len(found) == 1, f"DescribeTaskSets found {len(found)} task sets for one id"
    return found[0]["scale"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTaskSet refuses a scale one point above 100 percent and leaves the task set's scale as
    it was, while a scale of exactly 100 percent is applied and reads back."""
    ecs = ctx.client("ecs")
    net = ctx.network()

    family = ctx.unique_name("sim2real-tsscale-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{"name": "stub", "image": _IMAGE, "essential": True, "command": ["true"]}],
        tags=_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td_arn: ecs.delete_task_definitions(taskDefinitions=[a]))
    ctx.on_cleanup(lambda a=td_arn: ecs.deregister_task_definition(taskDefinition=a))

    cluster = ctx.unique_name("sim2real-tsscale-cl-")
    ecs.create_cluster(clusterName=cluster, tags=_TAG)
    ctx.on_cleanup(_tolerate_absent(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    service = ctx.unique_name("sim2real-tsscale-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, desiredCount=0, deploymentController={"type": "EXTERNAL"}, tags=_TAG
    )
    ctx.on_cleanup(lambda: _remove_service(ecs, cluster, service))

    ts_id = ecs.create_task_set(
        cluster=cluster,
        service=service,
        taskDefinition=td_arn,
        launchType="FARGATE",
        networkConfiguration={
            "awsvpcConfiguration": {
                "subnets": list(net.subnet_ids[:1]),
                "securityGroups": [net.security_group_id],
                "assignPublicIp": "DISABLED",
            }
        },
        scale={"value": 40.0, "unit": "PERCENT"},
        tags=_TAG,
    )["taskSet"]["id"]
    ctx.on_cleanup(
        _tolerate_absent(
            lambda: ecs.delete_task_set(cluster=cluster, service=service, taskSet=ts_id, force=True),
            "TaskSetNotFoundException",
            "ServiceNotFoundException",
        )
    )
    assert _scale_of(ecs, cluster, service, ts_id) == {"value": 40.0, "unit": "PERCENT"}, (
        "the new task set does not read back the scale it was created with"
    )

    def _rescale(value: float) -> dict:
        return ecs.update_task_set(
            cluster=cluster, service=service, taskSet=ts_id, scale={"value": value, "unit": "PERCENT"}
        )

    got = _code_and_message(lambda: _rescale(_CEILING + 1))
    assert got == (
        "InvalidParameterException",
        f"TaskSet Scale value for percent can not be greater than {_CEILING}",
    ), f"a scale of {_CEILING + 1} percent was refused with {got!r}"
    kept = _scale_of(ecs, cluster, service, ts_id)
    assert kept == {"value": 40.0, "unit": "PERCENT"}, f"the refused update changed the scale to {kept!r}"

    applied = _rescale(_CEILING)["taskSet"]
    assert applied["scale"] == {"value": _CEILING, "unit": "PERCENT"}, (
        f"UpdateTaskSet answered scale {applied['scale']!r} for a {_CEILING} percent update"
    )
    reread = _scale_of(ecs, cluster, service, ts_id)
    assert reread == {"value": _CEILING, "unit": "PERCENT"}, f"DescribeTaskSets reads scale {reread!r} after the update"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
