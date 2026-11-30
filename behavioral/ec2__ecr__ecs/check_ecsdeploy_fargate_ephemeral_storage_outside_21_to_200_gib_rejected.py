"""ecsdeploy-fargate-ephemeral-storage-outside-21-to-200-gib-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ecsdeploy-fargate-ephemeral-storage-outside-21-to-200-gib-rejected"
GROUP = "task-definition"
SERVICES = ["ecr", "ecs"]

_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Fargate task definition's ephemeralStorage is accepted at 21 and 200 GiB and refused at 20 and 201,
    registering no revision, so a deployment that sizes task scratch space learns the bound at register time.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_EphemeralStorage.html
    """
    ecs = ctx.client("ecs")
    repo = _repo(ctx)
    role_arn = _execution_role(ctx)
    family = ctx.unique_name("sim2real-ecsdeploy-eph-")

    def register(size: int) -> dict:
        return _register(ctx, family=family, cpu="2048", memory="4096", networkMode="awsvpc",
                         requiresCompatibilities=["FARGATE"], executionRoleArn=role_arn,
                         ephemeralStorage={"sizeInGiB": size},
                         containerDefinitions=[{"name": "service", "image": f"{repo['repositoryUri']}:1.0",
                                                "essential": True}])

    low = register(21)
    assert low["ephemeralStorage"] == {"sizeInGiB": 21}, f"control: 21 GiB read back {low.get('ephemeralStorage')!r}"
    for size, message in ((20, "EphemeralStorage size should be at least 21"),
                          (201, "EphemeralStorage size should be at most 200")):
        got = _error(lambda size=size: register(size))
        assert got == ("ClientException", message), (
            f"ephemeralStorage {size} GiB should be refused, got {got!r}"
        )
    listed = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
    assert listed == [low["taskDefinitionArn"]], f"the refused registrations added revisions: {listed!r}"
    high = register(200)
    assert high["revision"] == low["revision"] + 1, (
        f"200 GiB should register the next revision {low['revision'] + 1}, got {high['revision']!r}"
    )
    read = ecs.describe_task_definition(taskDefinition=high["taskDefinitionArn"])["taskDefinition"]
    assert read["ephemeralStorage"] == {"sizeInGiB": 200}, f"200 GiB read back {read.get('ephemeralStorage')!r}"


def _repo(ctx) -> dict:
    """A tagged ECR repository whose URI the task definitions reference; force-deleted on cleanup."""
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecs-repo-")
    repo = ecr.create_repository(repositoryName=name,
                                 tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(lambda: _teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                                     f"repository {name}"))
    return repo


def _execution_role(ctx) -> str:
    """The Fargate task execution role RegisterTaskDefinition requires once a container names an ECR image."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ecsdeploy-exec-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(lambda: _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_EXEC_POLICY),
                                     f"role policy {name}"))
    return iam.get_role(RoleName=name)["Role"]["Arn"]


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_GONE = ("NoSuchEntity", "ServiceNotFoundException", "ServiceNotActiveException",
         "ClusterNotFoundException", "RepositoryNotFoundException")
_DRAINING = ("DependencyViolation", "InvalidNetworkInterface.InUse", "ClusterContainsServicesException",
             "ClusterContainsTasksException", "UpdateInProgressException", "ResourceInUseException")


def _teardown(call, what: str, *, budget_s: float = 900.0) -> None:
    """One delete, retried while a dependency drains; a not-found is done, anything else raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith("NotFound") or code.endswith(".NotFound") or code in _GONE:
                return
            if code not in _DRAINING or time.monotonic() >= deadline:
                raise RuntimeError(f"could not delete {what}: {code}: {exc}") from exc
        time.sleep(10)


_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]


def _register(ctx, **kwargs) -> dict:
    """Register a task definition and pair it with deregister + delete."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs, tags=_ECS_TAGS)["taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn), f"deregister {arn}")
        _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]), f"delete {arn}")

    ctx.on_cleanup(_drop)
    return td


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
