"""ecracc-tagged-lifecycle-rule-without-a-tag-filter-rejected."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-tagged-lifecycle-rule-without-a-tag-filter-rejected"
GROUP = "negative-boundary"
SERVICES = ["ecr"]

_KEEP_TEN = {"rules": [{"rulePriority": 1, "description": "Keep only the last 10 images",
                        "selection": {"tagStatus": "any", "countType": "imageCountMoreThan",
                                      "countNumber": 10},
                        "action": {"type": "expire"}}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A `tagged` lifecycle selection without tagPrefixList/tagPatternList is refused and leaves the
    earlier policy; the same rule with tagPrefixList is accepted and stored as written."""
    ecr = ctx.client("ecr")
    name = _repo(ctx)["repositoryName"]
    ecr.put_lifecycle_policy(repositoryName=name, lifecyclePolicyText=json.dumps(_KEEP_TEN))
    tagged = json.loads(json.dumps(_KEEP_TEN))
    tagged["rules"][0]["selection"]["tagStatus"] = "tagged"
    err = _error(lambda: ecr.put_lifecycle_policy(
        repositoryName=name, lifecyclePolicyText=json.dumps(tagged)))
    want = ("InvalidParameterException",
            "Invalid parameter at 'LifecyclePolicyText' failed to satisfy constraint: 'Lifecycle "
            "policy validation failure: Must specify tagPrefixList or tagPatternList when "
            "tagStatus=TAGGED.'")
    assert err == want, (
        f"a tagged selection with no tag filter must be refused; got {err!r}, expected {want!r}")
    kept = json.loads(ecr.get_lifecycle_policy(repositoryName=name)["lifecyclePolicyText"])
    assert kept == _KEEP_TEN, f"the refused put must leave the earlier rule; read {kept!r}"

    tagged["rules"][0]["selection"]["tagPrefixList"] = ["release-"]
    ecr.put_lifecycle_policy(repositoryName=name, lifecyclePolicyText=json.dumps(tagged))
    fixed = json.loads(ecr.get_lifecycle_policy(repositoryName=name)["lifecyclePolicyText"])
    assert fixed["rules"][0]["selection"] == {
        "tagStatus": "tagged", "tagPrefixList": ["release-"], "countType": "imageCountMoreThan",
        "countNumber": 10}, f"the corrected rule must be stored as written; read {fixed!r}"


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


def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises. RAISES when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one cleanup delete, retrying while a dependency drains; NotFound counts as done.

    Any other error, or a dependency that never drains, raises so the leak is reported."""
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
                raise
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
    """An empty ECR repository, force-deleted on cleanup."""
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
    """Deregister and delete every revision of `family`, so a register that was expected to be
    refused but succeeded does not leak a revision."""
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
