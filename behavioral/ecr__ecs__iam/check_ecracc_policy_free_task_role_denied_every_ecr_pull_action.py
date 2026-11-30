"""ecracc-policy-free-task-role-denied-every-ecr-pull-action."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-policy-free-task-role-denied-every-ecr-pull-action"
GROUP = "permission-chain"
SERVICES = ["ecr", "ecs", "iam"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A task role naming no policy is implicitly denied every ECR pull action and the registry
    token on the role ARN read back from the task definition, while the execution role read off a
    sibling revision, holding the managed execution policy, is allowed the same actions.
    """
    ecs, iam = ctx.client("ecs"), ctx.client("iam")
    repo = _repo(ctx)
    _, task_role = _role(ctx)
    _, exec_role = _role(ctx, managed=(_EXEC_POLICY,))
    bare = _register(ctx, family=_family(ctx), networkMode="bridge", taskRoleArn=task_role,
                     containerDefinitions=[{"name": "web", "image": _IIS, "memory": 1024}])
    wired = _register(ctx, family=_family(ctx), networkMode="bridge", executionRoleArn=exec_role,
                      containerDefinitions=[{"name": "web", "image": _IIS, "memory": 1024}])

    read_task = ecs.describe_task_definition(
        taskDefinition=bare["taskDefinitionArn"])["taskDefinition"]
    read_exec = ecs.describe_task_definition(
        taskDefinition=wired["taskDefinitionArn"])["taskDefinition"]
    assert read_task.get("taskRoleArn") == task_role, f"taskRoleArn read back {read_task!r}"
    assert "executionRoleArn" not in read_task, (
        f"the bare revision has no execution role; read {read_task.get('executionRoleArn')!r}")
    assert read_exec.get("executionRoleArn") == exec_role, f"executionRoleArn read {read_exec!r}"

    arn = repo["repositoryArn"]
    # Positive control FIRST, polled: attach_role_policy is eventually consistent, and the deny
    # below would read identically for a role whose attachment had not yet propagated.
    allowed = _settled(iam, read_exec["executionRoleArn"], _PULL_ACTIONS, [arn],
                       {a: "allowed" for a in _PULL_ACTIONS},
                       "the execution role's managed policy allows the layer-pull actions")
    assert allowed == {a: "allowed" for a in _PULL_ACTIONS}, f"execution role decisions {allowed!r}"
    token = _decisions(iam, read_exec["executionRoleArn"], ["ecr:GetAuthorizationToken"], ["*"])
    assert token == {"ecr:GetAuthorizationToken": "allowed"}, f"execution role token {token!r}"

    denied = _decisions(iam, read_task["taskRoleArn"], _PULL_ACTIONS, [arn])
    assert denied == {a: "implicitDeny" for a in _PULL_ACTIONS}, (
        f"a policy-free task role must be implicitly denied every layer-pull action on {arn!r}; "
        f"got {denied!r}")
    token_denied = _decisions(iam, read_task["taskRoleArn"], ["ecr:GetAuthorizationToken"], ["*"])
    assert token_denied == {"ecr:GetAuthorizationToken": "implicitDeny"}, (
        f"a policy-free task role cannot obtain a registry token; got {token_denied!r}")


_TRUST_ECS_TASKS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_PULL_ACTIONS = ("ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                 "ecr:BatchCheckLayerAvailability")
_IIS = "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2019"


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


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency still draining, raise on anything else.

    A NotFound counts as done; a non-retryable code or an exhausted retry raises, so a failed
    delete is never silently swallowed.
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
            retryable = code in ("DeleteConflict", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise AssertionError(f"{what}: delete failed: {code}: {exc}") from exc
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
