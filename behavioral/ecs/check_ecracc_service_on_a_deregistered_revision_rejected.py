"""ecracc-service-on-a-deregistered-revision-rejected."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-service-on-a-deregistered-revision-rejected"
GROUP = "negative-boundary"
SERVICES = ["ecs"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A deregistered revision describes as INACTIVE; CreateService on its ARN fails with
    InvalidParameterException, on its bare family with ClientException, while an ACTIVE one works."""
    ecs = ctx.client("ecs")
    cluster = _cluster(ctx)
    live = _register(ctx, family=_family(ctx), networkMode="bridge",
                     containerDefinitions=[{"name": "web", "image": _BUSYBOX, "memory": 64}])
    svc = _ec2_service(ctx, cluster, live["taskDefinitionArn"])
    got = ecs.describe_services(cluster=cluster, services=[svc])["services"][0]
    assert got["taskDefinition"] == live["taskDefinitionArn"], f"control service {got!r}"

    family = _family(ctx)
    dead = _register(ctx, family=family, networkMode="bridge",
                     containerDefinitions=[{"name": "web", "image": _BUSYBOX, "memory": 64}])
    ecs.deregister_task_definition(taskDefinition=dead["taskDefinitionArn"])
    read = ecs.describe_task_definition(taskDefinition=dead["taskDefinitionArn"])["taskDefinition"]
    assert read["status"] == "INACTIVE", f"a deregistered revision describes INACTIVE; {read!r}"

    names = [ctx.unique_name("sim2real-ecracc-svc-") for _ in range(2)]
    for n in names:
        ctx.on_cleanup(lambda n=n: _delete_service(ecs, cluster, n))
    by_arn, msg = _error(lambda: ecs.create_service(
        cluster=cluster, serviceName=names[0], taskDefinition=dead["taskDefinitionArn"],
        desiredCount=0, launchType="EC2"))
    assert by_arn == "InvalidParameterException", f"service on an INACTIVE ARN: {by_arn!r}"
    want = "TaskDefinition is inactive"
    assert msg == want, f"INACTIVE ARN refusal message: expected {want!r}, got {msg!r}"
    by_family, msg = _error(lambda: ecs.create_service(
        cluster=cluster, serviceName=names[1], taskDefinition=family, desiredCount=0,
        launchType="EC2"))
    assert by_family == "ClientException", f"service on an all-inactive family: {by_family!r}"
    want = "TaskDefinition not found."
    assert msg == want, f"all-inactive family refusal message: expected {want!r}, got {msg!r}"
    listed = sorted(a.rsplit("/", 1)[1] for a in ecs.list_services(cluster=cluster)["serviceArns"])
    assert listed == [svc], f"only the control service may exist; listed {listed!r}"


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises. RAISES when the call succeeds: real AWS
    rejects it, so there is no error to compare."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency still draining, never raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises, so the
    runner records the failure in cleanup_detail.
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
    """Deregister and delete every revision of `family` — a net for a register that was expected
    to be refused but succeeded, so no revision leaks."""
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
