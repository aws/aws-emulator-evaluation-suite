"""ecsnt-service-naming-a-missing-cluster-or-task-definition-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsnt-service-naming-a-missing-cluster-or-task-definition-rejected"
GROUP = "service"
SERVICES = ['ecs']

#: A service's own delete must drain before its cluster's delete stops seeing it.
_TEARDOWN_DEADLINE_S = 480


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """CreateService refuses a nonexistent cluster with ClusterNotFoundException and a
    nonexistent task definition with ClientException, each refusal leaving no service behind;
    the identical call succeeds once both references resolve."""
    ecs = ctx.client("ecs")
    tok = ctx.unique_name("sim2real-ecsnt-")
    _cluster(ctx, tok)
    td = _bridge_definition(ctx, tok)
    code, msg = _error(lambda: ecs.create_service(cluster=f"{tok}-ghost", serviceName=tok,
                                                  taskDefinition=td, desiredCount=0,
                                                  launchType="EC2"))
    assert code == "ClusterNotFoundException", f"missing cluster: {code!r} {msg!r}"
    assert msg == "Cluster not found.", f"missing cluster message: {msg!r}"
    code, msg = _error(lambda: ecs.create_service(cluster=tok, serviceName=tok,
                                                  taskDefinition=f"{tok}-ghost:1", desiredCount=0,
                                                  launchType="EC2"))
    assert code == "ClientException", f"missing task definition: {code!r} {msg!r}"
    assert msg == "TaskDefinition not found.", f"missing task definition message: {msg!r}"
    assert ecs.list_services(cluster=tok)["serviceArns"] == [], "a refusal left a service"
    ecs.create_service(cluster=tok, serviceName=tok, taskDefinition=td, desiredCount=0,
                       launchType="EC2")
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ecs.delete_service(cluster=tok, service=tok, force=True), f"service {tok}", codes=()))
    listed = ecs.list_services(cluster=tok)["serviceArns"]
    assert len(listed) == 1, f"the control service: {listed!r}"


def _bridge_definition(ctx, family: str) -> str:
    """An EC2 bridge-mode definition: a service on it needs no VPC."""
    return _task_definition(ctx, family, requiresCompatibilities=["EC2"], networkMode="bridge",
                            cpu=None, memory=None,
                            containerDefinitions=[_container(memory=128, portMappings=[])])[
        "taskDefinitionArn"]


_IMAGE = "public.ecr.aws/docker/library/nginx:1.30"


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (a draining service).

    A failed delete raises once the window runs out: only the resource's own not-found code
    means it is already gone.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise
        time.sleep(5)


def _cluster(ctx, name: str, **kw) -> dict:
    """An ECS cluster with Fargate capacity providers enabled."""
    ecs = ctx.client("ecs")
    kw.setdefault("capacityProviders", ["FARGATE", "FARGATE_SPOT"])
    out = ecs.create_cluster(clusterName=name, **kw)["cluster"]
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ecs.delete_cluster(cluster=name), f"cluster {name}",
        codes=("ClusterContainsServicesException", "ClusterContainsTasksException")))
    return out


def _container(**overrides) -> dict:
    """A container named `app`, serving TCP 80 off a public nginx image."""
    c = {"name": "app", "image": _IMAGE, "essential": True,
         "portMappings": [{"containerPort": 80, "protocol": "tcp"}]}
    c.update(overrides)
    return c


def _task_definition(ctx, family: str, **kw) -> dict:
    """A Fargate awsvpc 256/512 task definition; deregistered and deleted on cleanup."""
    ecs = ctx.client("ecs")
    args = {"family": family, "requiresCompatibilities": ["FARGATE"], "networkMode": "awsvpc",
            "cpu": "256", "memory": "512", "containerDefinitions": [_container()]}
    args.update(kw)
    td = ecs.register_task_definition(**{k: v for k, v in args.items() if v is not None})[
        "taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _delete() -> None:
        _retry_teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn),
                        f"task definition {arn}", codes=())
        _retry_teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]),
                        f"task definition {arn} delete", codes=())

    ctx.on_cleanup(_delete)
    return td


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
