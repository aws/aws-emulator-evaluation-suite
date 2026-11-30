"""ecracc-repository-policy-naming-a-missing-execution-role-rejected."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-repository-policy-naming-a-missing-execution-role-rejected"
GROUP = "reference"
SERVICES = ["ecr", "ecs", "iam"]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTaskDefinition stores an executionRoleArn naming a nonexistent role verbatim, while
    SetRepositoryPolicy granting that ARN is refused with InvalidParameterException ('Principal
    not found') and leaves the policy unchanged; the same grant to a real role is accepted."""
    ecs, ecr, iam = ctx.client("ecs"), ctx.client("ecr"), ctx.client("iam")
    repo = _repo(ctx)
    name = repo["repositoryName"]
    image = f"{repo['repositoryUri']}:v1"
    exec_name, exec_role = _role(ctx, managed=(_EXEC_POLICY,))
    missing_name = ctx.unique_name("sim2real-ecracc-ghost-")
    missing_arn = exec_role.rsplit("/", 1)[0] + "/" + missing_name

    ghost = _register(ctx, family=_family(ctx), networkMode="bridge", executionRoleArn=missing_arn,
                      containerDefinitions=[{"name": "app", "image": image, "memory": 64}])
    assert ghost["executionRoleArn"] == missing_arn, (
        f"ECS must store the unvalidated execution role verbatim; got {ghost.get('executionRoleArn')!r}")
    absent = _error(lambda: iam.get_role(RoleName=missing_name))
    want = ("NoSuchEntity", f"The role with name {missing_name} cannot be found.")
    assert absent == want, f"the ghost role must not exist in IAM; GetRole gave {absent!r}, expected {want!r}"
    real = _register(ctx, family=_family(ctx), networkMode="bridge", executionRoleArn=exec_role,
                     containerDefinitions=[{"name": "app", "image": image, "memory": 64}])

    def grant(principal: str) -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "ServicePull", "Effect": "Allow", "Principal": {"AWS": principal},
             "Action": list(_PULL_ACTIONS)}]})

    # Positive control, retried on the ONE refusal a fresh role produces until IAM propagates it.
    def _try_control() -> str:
        try:
            ecr.set_repository_policy(repositoryName=name, policyText=grant(real["executionRoleArn"]))
            return "OK"
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
            return exc.response["Error"]["Code"]

    accepted = _poll(_try_control, lambda r: r == "OK", timeout_s=_budget_s(ctx, 120.0),
                     interval_s=4.0,
                     description=f"SetRepositoryPolicy granting the real execution role {exec_name}")
    assert accepted == "OK", f"control grant {accepted!r}"
    stored = json.loads(ecr.get_repository_policy(repositoryName=name)["policyText"])
    stmt = stored["Statement"][0]
    assert (stmt["Sid"], stmt["Effect"], sorted(stmt["Action"])) == (
        "ServicePull", "Allow", sorted(_PULL_ACTIONS)), f"stored control policy {stored!r}"

    err = _error(lambda: ecr.set_repository_policy(
        repositoryName=name, policyText=grant(ghost["executionRoleArn"])))
    want = ("InvalidParameterException",
            "Invalid parameter at 'PolicyText' failed to satisfy constraint: 'Principal not found'")
    assert err == want, (
        f"a repository policy naming the non-existent role {missing_arn!r} must be refused "
        f"{want!r}; got {err!r}")
    after = json.loads(ecr.get_repository_policy(repositoryName=name)["policyText"])
    assert after == stored, f"the refused write must leave the policy unchanged; now {after!r}"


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
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one cleanup delete, retrying a dependency still draining; NotFound counts as done.

    Any other error, or a dependency that never drains, raises.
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
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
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
    """Deregister and delete every revision of `family`, so a register expected to be refused but
    accepted does not leak a revision."""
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
        teardown_code = exc.response.get("Error", {}).get("Code", "")
        if teardown_code not in ("ServiceNotFoundException",):
            raise RuntimeError(f"service {name}: {exc}") from exc
        return
    try:
        ecs.get_waiter("services_inactive").wait(cluster=cluster, services=[name],
                                                 WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"service {name} did not reach INACTIVE: {exc}") from exc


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
