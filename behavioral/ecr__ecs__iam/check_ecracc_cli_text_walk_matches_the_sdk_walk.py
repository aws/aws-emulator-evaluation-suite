"""ecracc-cli-text-walk-matches-the-sdk-walk."""

from __future__ import annotations

import json
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ecracc-cli-text-walk-matches-the-sdk-walk"
GROUP = "cli-parity"
SERVICES = ["ecr", "ecs", "iam"]

require_tools("aws")


@tags("axis:happy-path", "cap:c1", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The CLI's `--query ... --output text` JMESPath projections over ecs, ecr and iam must read
    exactly what the SDK reads: service and task-definition ARNs, an absent `executionRoleArn`
    rendered as the literal `None`, an empty policy list as nothing, and `repositoryUri`.
    """
    ecs, ecr = ctx.client("ecs"), ctx.client("ecr")
    repo = _repo(ctx)
    task_name, task_role = _role(ctx)
    cluster = _cluster(ctx)
    td = _register(ctx, family=_family(ctx), networkMode="bridge", taskRoleArn=task_role,
                   containerDefinitions=[{"name": "web", "image": _IIS, "memory": 1024}])
    svc = _ec2_service(ctx, cluster, td["taskDefinitionArn"])

    def cli(*args: str) -> str:
        out = subprocess.run(["aws", *args, "--region", ctx.region, "--output", "text"],
                             env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, f"aws {' '.join(args)} exited {out.returncode}: {out.stderr!r}"
        return out.stdout.strip()

    sdk_arns = ecs.list_services(cluster=cluster)["serviceArns"]
    assert [a.rsplit("/", 1)[1] for a in sdk_arns] == [svc], f"SDK ListServices {sdk_arns!r}"
    cli_arns = cli("ecs", "list-services", "--cluster", cluster, "--query", "serviceArns")
    assert cli_arns.split() == sdk_arns, f"CLI serviceArns {cli_arns!r} != SDK {sdk_arns!r}"

    cli_td = cli("ecs", "describe-services", "--cluster", cluster, "--services", *sdk_arns,
                 "--query", "services[].taskDefinition")
    assert cli_td == td["taskDefinitionArn"], (
        f"CLI services[].taskDefinition {cli_td!r}, registered {td['taskDefinitionArn']!r}")

    q = ["ecs", "describe-task-definition", "--task-definition", cli_td, "--query"]
    sdk_td = ecs.describe_task_definition(taskDefinition=cli_td)["taskDefinition"]
    assert cli(*q, "taskDefinition.containerDefinitions[].image") == _IIS == (
        sdk_td["containerDefinitions"][0]["image"]), f"image disagreement; SDK read {sdk_td!r}"
    cli_exec = cli(*q, "taskDefinition.executionRoleArn")
    assert cli_exec == "None" and "executionRoleArn" not in sdk_td, (
        f"an absent executionRoleArn renders as 'None' in text output; CLI {cli_exec!r}, SDK "
        f"{sdk_td.get('executionRoleArn')!r}")
    cli_task = cli(*q, "taskDefinition.taskRoleArn")
    assert cli_task == sdk_td["taskRoleArn"] == task_role, (
        f"taskRoleArn CLI {cli_task!r}, SDK {sdk_td.get('taskRoleArn')!r}, created {task_role!r}")

    role_name = cli_task.rsplit("/", 1)[1]
    attached = cli("iam", "list-attached-role-policies", "--role-name", role_name,
                   "--query", "AttachedPolicies[].PolicyName")
    inline = cli("iam", "list-role-policies", "--role-name", role_name, "--query", "PolicyNames")
    assert (role_name, attached, inline) == (task_name, "", ""), (
        f"the policy-free task role {task_name!r} must list nothing; CLI read role "
        f"{role_name!r} attached={attached!r} inline={inline!r}")

    cli_uri = cli("ecr", "describe-repositories", "--repository-names", repo["repositoryName"],
                  "--query", "repositories[0].repositoryUri")
    sdk_uri = ecr.describe_repositories(
        repositoryNames=[repo["repositoryName"]])["repositories"][0]["repositoryUri"]
    assert cli_uri == sdk_uri == repo["repositoryUri"], (
        f"repositoryUri CLI {cli_uri!r}, SDK {sdk_uri!r}, created {repo['repositoryUri']!r}")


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
    """Run one delete for on_cleanup: retry a dependency still draining; a failed delete raises."""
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
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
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
