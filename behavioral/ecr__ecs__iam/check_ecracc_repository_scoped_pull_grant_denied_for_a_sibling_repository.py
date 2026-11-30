"""ecracc-repository-scoped-pull-grant-denied-for-a-sibling-repository."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-repository-scoped-pull-grant-denied-for-a-sibling-repository"
GROUP = "permission-chain"
SERVICES = ["ecr", "ecs", "iam"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An inline Allow naming one repository ARN authorizes exactly that ARN: the same pull
    actions read implicitDeny on a sibling repository whose name shares the prefix, and
    GetAuthorizationToken stays implicitDeny too since nothing grants it.
    """
    ecs, iam = ctx.client("ecs"), ctx.client("iam")
    target = _repo(ctx)
    ecr = ctx.client("ecr")
    sibling_name = target["repositoryName"] + "-sibling"
    sibling = ecr.create_repository(repositoryName=sibling_name,
                                    tags=[{"Key": "sim2real", "Value": "ecracc"}])["repository"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ecr.delete_repository(repositoryName=sibling_name, force=True),
        f"repository {sibling_name}"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Sid": "PullOne", "Effect": "Allow", "Action": list(_PULL_ACTIONS),
         "Resource": target["repositoryArn"]}]}
    _, task_role = _role(ctx, inline={"pull-one": grant})
    td = _register(ctx, family=_family(ctx), networkMode="bridge", taskRoleArn=task_role,
                   containerDefinitions=[{"name": "app", "image": f"{target['repositoryUri']}:v1",
                                          "memory": 64}])
    role = ecs.describe_task_definition(
        taskDefinition=td["taskDefinitionArn"])["taskDefinition"]["taskRoleArn"]
    assert role == task_role, f"taskRoleArn read back {role!r}"

    allowed = _settled(iam, role, _PULL_ACTIONS, [target["repositoryArn"]],
                       {a: "allowed" for a in _PULL_ACTIONS}, "the inline grant to take effect")
    assert allowed == {a: "allowed" for a in _PULL_ACTIONS}, f"granted repository {allowed!r}"
    denied = _decisions(iam, role, _PULL_ACTIONS, [sibling["repositoryArn"]])
    assert denied == {a: "implicitDeny" for a in _PULL_ACTIONS}, (
        f"the grant names {target['repositoryArn']!r} only; on {sibling['repositoryArn']!r} every "
        f"pull action must be implicitly denied, got {denied!r}")
    token = _decisions(iam, role, ["ecr:GetAuthorizationToken"], ["*"])
    assert token == {"ecr:GetAuthorizationToken": "implicitDeny"}, (
        f"nothing grants the registry token, so it must be implicitly denied; got {token!r}")


_TRUST_ECS_TASKS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_PULL_ACTIONS = ("ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                 "ecr:BatchCheckLayerAvailability")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return it (AssertionError on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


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


def _decisions(iam, role_arn: str, actions, resources) -> dict[str, str]:
    """SimulatePrincipalPolicy as {action: decision}, retrying only a not-yet-visible role."""
    deadline = time.monotonic() + 60.0
    while True:
        try:
            res = iam.simulate_principal_policy(PolicySourceArn=role_arn, ActionNames=list(actions),
                                                ResourceArns=list(resources))
            return {r["EvalActionName"]: r["EvalDecision"] for r in res["EvaluationResults"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or time.monotonic() > deadline:
                raise
        time.sleep(3.0)


def _settled(iam, role_arn: str, actions, resources, want: dict[str, str],
             what: str) -> dict[str, str]:
    """Poll the simulation until the POSITIVE control reads `want` (IAM is eventually consistent
    after attach/put), then return the full decision map for the caller to grade."""
    return _poll(lambda: _decisions(iam, role_arn, actions, resources),
                 lambda d: all(d.get(a) == v for a, v in want.items()),
                 timeout_s=90.0, interval_s=3.0, description=what)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
