"""ecracc-bare-role-names-expand-to-role-arns-at-register."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-bare-role-names-expand-to-role-arns-at-register"
GROUP = "reference"
SERVICES = ["ecr", "ecs", "iam"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ECS expands a bare or path-qualified role name given as executionRoleArn/taskRoleArn into
    the role's full ARN, exactly the ARN IAM reports for that role, so a name-to-ARN join a
    caller performs against the task definition lands on the right role.
    """
    ecs, iam = ctx.client("ecs"), ctx.client("iam")
    repo = _repo(ctx)
    exec_name, exec_arn = _role(ctx, managed=(_EXEC_POLICY,))
    task_name, task_arn = _role(ctx)
    td = _register(ctx, family=_family(ctx), networkMode="bridge", executionRoleArn=exec_name,
                   taskRoleArn=task_name,
                   containerDefinitions=[{"name": "app", "image": f"{repo['repositoryUri']}:v1",
                                          "memory": 64}])
    read = ecs.describe_task_definition(taskDefinition=td["taskDefinitionArn"])["taskDefinition"]
    assert (read.get("executionRoleArn"), read.get("taskRoleArn")) == (exec_arn, task_arn), (
        f"bare names {exec_name!r}/{task_name!r} must expand to the IAM ARNs "
        f"{exec_arn!r}/{task_arn!r}; read {read.get('executionRoleArn')!r}/"
        f"{read.get('taskRoleArn')!r}")
    joined = iam.get_role(RoleName=read["taskRoleArn"].rsplit("/", 1)[1])["Role"]["Arn"]
    assert joined == task_arn, f"the stripped name must resolve back to {task_arn!r}; got {joined!r}"

    pathed = f"service-role/{ctx.unique_name('sim2real-ecracc-p-')}"
    td2 = _register(ctx, family=_family(ctx), networkMode="bridge", executionRoleArn=pathed,
                    containerDefinitions=[{"name": "app", "image": _BUSYBOX, "memory": 64}])
    want = exec_arn.rsplit(":role/", 1)[0] + ":role/" + pathed
    read2 = ecs.describe_task_definition(taskDefinition=td2["taskDefinitionArn"])["taskDefinition"]
    assert read2.get("executionRoleArn") == want, (
        f"a path-qualified name must expand under the same account; want {want!r}, got "
        f"{read2.get('executionRoleArn')!r}")


# ===== helpers =====
_TRUST_ECS_TASKS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_PULL_ACTIONS = ("ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                 "ecr:BatchCheckLayerAvailability")
_IIS = "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2019"
_BUSYBOX = "public.ecr.aws/docker/library/busybox:latest"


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
    """Run one delete for on_cleanup: retry a dependency still draining; a failed delete raises.

    Only the resource's own not-found codes mean it is gone.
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


def _cluster(ctx) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecracc-cl-")
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": "ecracc"}])
    ctx.on_cleanup(lambda: _teardown(lambda: ecs.delete_cluster(cluster=name), f"cluster {name}"))
    return name


def _ec2_service(ctx, cluster: str, td_arn: str) -> str:
    """A zero-desired EC2-launch-type service (bridge networking: no subnet, no capacity needed)."""
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecracc-svc-")
    ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=td_arn, desiredCount=0,
                       launchType="EC2")
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, name))
    return name


def _delete_service(ecs, cluster: str, name: str) -> None:
    """Force-delete and wait for INACTIVE, so the cluster delete that follows is not refused."""
    try:
        ecs.delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ServiceNotActiveException",
                                             "ClusterNotFoundException"):
            return
        raise
    ecs.get_waiter("services_inactive").wait(cluster=cluster, services=[name],
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 150})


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
