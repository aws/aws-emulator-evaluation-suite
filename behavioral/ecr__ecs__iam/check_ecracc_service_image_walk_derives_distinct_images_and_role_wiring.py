"""ecracc-service-image-walk-derives-distinct-images-and-role-wiring."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-service-image-walk-derives-distinct-images-and-role-wiring"
GROUP = "derivation"
SERVICES = ["ecr", "ecs", "iam"]


@tags("axis:happy-path", "cap:c1", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListServices and DescribeServices resolve to the exact revision ARN each service was
    created on; the images read back from those revisions dedupe to the right set when two
    services share one, and each revision's role wiring matches what IAM itself holds for it.
    """
    ecs, ecr, iam = ctx.client("ecs"), ctx.client("ecr"), ctx.client("iam")
    repo = _repo(ctx)
    task_role_name, task_role_arn = _role(ctx)
    exec_role_name, exec_role_arn = _role(ctx, managed=(_EXEC_POLICY,))
    cluster = _cluster(ctx)

    web = _register(ctx, family=_family(ctx), networkMode="bridge", taskRoleArn=task_role_arn,
                    containerDefinitions=[{"name": "web", "image": _BUSYBOX, "memory": 64}])
    pair = _register(ctx, family=_family(ctx), networkMode="bridge", taskRoleArn=task_role_arn,
                     executionRoleArn=exec_role_arn,
                     containerDefinitions=[
                         {"name": "web", "image": _BUSYBOX, "memory": 64},
                         {"name": "app", "image": f"{repo['repositoryUri']}:v1", "memory": 64}])
    created = {
        _ec2_service(ctx, cluster, web["taskDefinitionArn"]): web["taskDefinitionArn"],
        _ec2_service(ctx, cluster, web["taskDefinitionArn"]): web["taskDefinitionArn"],
        _ec2_service(ctx, cluster, pair["taskDefinitionArn"]): pair["taskDefinitionArn"],
    }

    arns = [a for p in ecs.get_paginator("list_services").paginate(cluster=cluster)
            for a in p.get("serviceArns") or []]
    names = sorted(a.rsplit("/", 1)[1] for a in arns)
    assert names == sorted(created), (
        f"ListServices on {cluster!r} returned {names!r}, the cluster holds {sorted(created)!r}")

    described = ecs.describe_services(cluster=cluster, services=arns)
    assert described.get("failures") == [], f"DescribeServices failures: {described['failures']!r}"
    by_name = {s["serviceName"]: s["taskDefinition"] for s in described["services"]}
    assert by_name == created, (
        f"each service must report the revision ARN it was created on; got {by_name!r}, "
        f"expected {created!r}")

    images: set[str] = set()
    wiring: dict[str, tuple] = {}
    for td_arn in sorted(set(by_name.values())):
        td = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
        images.update(c["image"] for c in td["containerDefinitions"])
        wiring[td_arn] = (td.get("executionRoleArn"), td.get("taskRoleArn"))
    want_images = {_BUSYBOX, f"{repo['repositoryUri']}:v1"}
    assert images == want_images, (
        f"the walk derived images {sorted(images)!r}, expected the distinct set "
        f"{sorted(want_images)!r} (three services, two revisions, one shared image)")
    assert wiring[web["taskDefinitionArn"]] == (None, task_role_arn), (
        f"the shared revision must carry the task role and NO execution role; read "
        f"{wiring[web['taskDefinitionArn']]!r}")
    assert wiring[pair["taskDefinitionArn"]] == (exec_role_arn, task_role_arn), (
        f"the two-container revision must carry both roles; read "
        f"{wiring[pair['taskDefinitionArn']]!r}")

    # The role the revisions name is the role IAM holds, and it carries no permission at all.
    assert task_role_arn.rsplit("/", 1)[1] == task_role_name, f"role ARN {task_role_arn!r}"
    attached = iam.list_attached_role_policies(RoleName=task_role_name)["AttachedPolicies"]
    inline = iam.list_role_policies(RoleName=task_role_name)["PolicyNames"]
    assert (attached, inline) == ([], []), (
        f"the task role must hold no policy; attached={attached!r} inline={inline!r}")
    exec_attached = [p["PolicyArn"] for p in
                     iam.list_attached_role_policies(RoleName=exec_role_name)["AttachedPolicies"]]
    assert exec_attached == [_EXEC_POLICY], (
        f"the execution role must hold exactly the managed execution policy; got {exec_attached!r}")

    uri = ecr.describe_repositories(repositoryNames=[repo["repositoryName"]])["repositories"][0][
        "repositoryUri"]
    assert f"{uri}:v1" in images, (
        f"the repository URI {uri!r} must be the registry path the revision references; the "
        f"walk saw {sorted(images)!r}")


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
    """Run one delete for on_cleanup: retry a dependency still draining, else raise.

    Only the resource's own not-found code counts as done; everything else, including a
    dependency that never drains, raises so the runner records the leak in `cleanup_detail`.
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
