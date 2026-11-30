"""ecracc-fargate-ecr-image-without-an-execution-role-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-fargate-ecr-image-without-an-execution-role-rejected"
GROUP = "negative-boundary"
SERVICES = ["ecr", "ecs", "iam"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FARGATE revision pulling a private ECR image with no execution role is refused, with the
    identical containers registering when the image is public, an execution role is named, or the
    revision is EC2-only — only Fargate's pull credentials come solely from the execution role.
    """
    repo = _repo(ctx)
    image = f"{repo['repositoryUri']}:latest"
    _, exec_role_arn = _role(ctx, managed=(_EXEC_POLICY,))
    fargate = {"networkMode": "awsvpc", "requiresCompatibilities": ["FARGATE"], "cpu": "256",
               "memory": "512"}

    # Positive controls first: each differs from the refused request in exactly one input.
    with_role = _register(ctx, family=_family(ctx), executionRoleArn=exec_role_arn,
                          containerDefinitions=[{"name": "app", "image": image}], **fargate)
    assert with_role["executionRoleArn"] == exec_role_arn, (
        f"the accepted revision must keep its execution role; got {with_role!r}")
    public = _register(ctx, family=_family(ctx),
                       containerDefinitions=[{"name": "app", "image": _BUSYBOX}], **fargate)
    assert "executionRoleArn" not in public, (
        f"a public-image Fargate revision registers with no execution role; got {public!r}")
    ec2_only = _register(ctx, family=_family(ctx), networkMode="bridge",
                         requiresCompatibilities=["EC2"],
                         containerDefinitions=[{"name": "app", "image": image, "memory": 64}])
    assert ec2_only["requiresCompatibilities"] == ["EC2"], (
        f"an EC2-only revision may pull ECR through the instance role; got {ec2_only!r}")

    ecs = ctx.client("ecs")
    family = _family(ctx)
    ctx.on_cleanup(lambda: _drop_family_revisions(ctx, family))
    want = ("ClientException",
            "Fargate requires task definition to have execution role ARN to support ECR images.")
    got = _error(lambda: ecs.register_task_definition(
        family=family, containerDefinitions=[{"name": "app", "image": image}], **fargate))
    assert got == want, (
        f"a Fargate revision pulling {image!r} with no execution role must be refused with "
        f"{want!r}; got {got!r}")
    mixed = _error(lambda: ecs.register_task_definition(
        family=family, containerDefinitions=[{"name": "sidecar", "image": _BUSYBOX},
                                             {"name": "app", "image": image}], **fargate))
    assert mixed == want, (
        f"one ECR container among public ones must still be refused with {want!r}; got {mixed!r}")

    listed = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
    assert listed == [], f"the refused registrations must create no revision; listed {listed!r}"


_TRUST_ECS_TASKS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_BUSYBOX = "public.ecr.aws/docker/library/busybox:latest"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency still draining, then raise.

    A NotFound counts as done; anything else re-raises once the retry budget is spent.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise AssertionError(f"{what}: {code}: {exc}") from exc
        time.sleep(5.0)


def _role(ctx, *, managed: tuple[str, ...] = (), inline: dict | None = None) -> tuple[str, str]:
    """A role trusted by ecs-tasks; returns (name, arn). Cleanup detaches, drops inline, deletes."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ecracc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST_ECS_TASKS),
                          Tags=[{"Key": "sim2real", "Value": "ecracc"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(lambda p=policy: _teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=p), f"detach {p} from {name}"))
    for pname, doc in (inline or {}).items():
        iam.put_role_policy(RoleName=name, PolicyName=pname, PolicyDocument=json.dumps(doc))
        ctx.on_cleanup(lambda p=pname: _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=p), f"inline {p} on {name}"))
    return name, arn


def _repo(ctx) -> dict:
    """An empty ECR repository of our own; force-deleted on cleanup."""
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecracc-repo-")
    repo = ecr.create_repository(repositoryName=name,
                                 tags=[{"Key": "sim2real", "Value": "ecracc"}])["repository"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ecr.delete_repository(repositoryName=name, force=True), f"repository {name}"))
    return repo


def _family(ctx) -> str:
    return ctx.unique_name("sim2real-ecracc-td-")


def _register(ctx, **kwargs) -> dict:
    """RegisterTaskDefinition; the revision is deregistered and deleted on cleanup."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs)["taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn), f"deregister {arn}")
        _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]), f"delete {arn}")

    ctx.on_cleanup(_drop)
    return td


def _drop_family_revisions(ctx, family: str) -> None:
    """Deregister and delete every revision of `family` — the net for a register that was expected
    to be refused but was not (an emulator accepting it must not leak a revision)."""
    ecs = ctx.client("ecs")
    for status in ("ACTIVE", "INACTIVE"):
        for page in ecs.get_paginator("list_task_definitions").paginate(
                familyPrefix=family, status=status):
            for arn in page.get("taskDefinitionArns") or []:
                _teardown(lambda a=arn: ecs.deregister_task_definition(taskDefinition=a),
                          f"deregister {arn}")
                _teardown(lambda a=arn: ecs.delete_task_definitions(taskDefinitions=[a]),
                          f"delete {arn}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
