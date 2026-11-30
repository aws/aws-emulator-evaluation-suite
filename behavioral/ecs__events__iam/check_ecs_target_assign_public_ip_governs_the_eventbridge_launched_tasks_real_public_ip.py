"""ecs-target-assign-public-ip-governs-the-eventbridge-launched-tasks-real-public-ip."""

from __future__ import annotations

import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-target-assign-public-ip-governs-the-eventbridge-launched-tasks-real-public-ip"
GROUP = "event-propagation"
SERVICES = ["ecs", "events", "iam"]

_LAUNCH_DEADLINE_S = 420
_REPUBLISH_S = 30.0
_ATTACH_DEADLINE_S = 240.0


@tags("axis:happy-path", "concern:e2e", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """A Fargate ECS target's AssignPublicIp is not an echo: on the task EventBridge actually
    launches, its ENI gets a real public IP when ENABLED and none when DISABLED on an identical
    twin target in the same rule.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-networking-awsvpc.html
    """
    ev = ctx.client("events")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    tok = ctx.unique_name("sim2real-ebecs-")
    cluster_arn = _cluster(ctx, tok)
    task_role = _role(ctx, f"{tok}-task", "ecs-tasks.amazonaws.com")
    ev_role = _events_role(ctx, f"{tok}-ev", task_role)
    _family_cleanup(ctx, tok)
    td_arn = _register(ctx, tok, task_role)["taskDefinitionArn"]

    _rule(ctx, tok, EventPattern=json.dumps({"source": [tok]}))
    resp = ev.put_targets(Rule=tok, Targets=[
        _ecs_target("public", cluster_arn, ev_role, td_arn, net, assign_public_ip="ENABLED", marker="public"),
        _ecs_target("private", cluster_arn, ev_role, td_arn, net, assign_public_ip="DISABLED", marker="private"),
    ])
    assert resp["FailedEntryCount"] == 0, f"PutTargets rejected a target: {resp['FailedEntries']!r}"

    published = 0
    last_put = 0.0
    launched: dict = {}
    deadline = time.monotonic() + _LAUNCH_DEADLINE_S
    while time.monotonic() < deadline:
        if time.monotonic() - last_put > _REPUBLISH_S:
            put = ev.put_events(Entries=[{"Source": tok, "DetailType": "deploy", "Detail": "{}"}])
            assert put["FailedEntryCount"] == 0, f"PutEvents rejected the event: {put!r}"
            published, last_put = published + 1, time.monotonic()
        launched = _launched(ctx, tok)
        # Exit on ANY task from each target, never on the public-IP outcome expected: the
        # assertion below must be able to fail.
        if {"public", "private"} <= set(launched):
            break
        time.sleep(5)
    assert {"public", "private"} <= set(launched), (
        f"after {published} event(s) in {_LAUNCH_DEADLINE_S}s the targets launched {sorted(launched)!r}, "
        f"expected one task per target"
    )

    public_eni = _eni_id(_await_attached(ctx, cluster_arn, launched["public"][0]["taskArn"]))
    private_eni = _eni_id(_await_attached(ctx, cluster_arn, launched["private"][0]["taskArn"]))
    public_ip = _eni_public_ip(ec2, public_eni)
    private_ip = _eni_public_ip(ec2, private_eni)

    assert public_ip is not None and ipaddress.ip_address(public_ip).is_global, (
        f"the EventBridge-launched target with AssignPublicIp ENABLED must get a real public IP "
        f"on its ENI {public_eni!r}, got {public_ip!r}"
    )
    assert private_ip is None, (
        f"the identical twin target with AssignPublicIp DISABLED must get no public IP on its "
        f"ENI {private_eni!r}, got {private_ip!r}"
    )


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _teardown(what: str, fn, *not_found: str) -> None:
    """A teardown step: returns only on the resource's own not-found codes, raises everything else."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code not in not_found:
            raise AssertionError(f"teardown of {what} failed: {code}: {exc}") from exc


def _retry_teardown(what: str, fn, retry_codes: tuple[str, ...]) -> None:
    """Retry a delete through a transient refusal (ENIs detaching, attachments updating).

    Raises if the deadline runs out, instead of leaving the failure unobserved.
    """
    deadline = time.monotonic() + _TEARDOWN_S
    code = "unattempted"
    while time.monotonic() < deadline:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in retry_codes:
                raise AssertionError(f"teardown of {what} failed: {code}: {exc}") from exc
        time.sleep(10)
    raise AssertionError(f"could not delete {what} within {_TEARDOWN_S}s; last code {code}")

def _role(ctx, name: str, service: str, max_session_s: int | None = None) -> str:
    """A role trusting one service principal; its cleanup strips every policy first."""
    iam = ctx.client("iam")
    kwargs = {}
    if max_session_s is not None:
        kwargs["MaxSessionDuration"] = max_session_s
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()], **kwargs)["Role"]["Arn"]

    def _drop() -> None:
        for p in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            _teardown(f"inline policy {p} on {name}",
                      lambda p=p: iam.delete_role_policy(RoleName=name, PolicyName=p), "NoSuchEntity")
        for p in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
            _teardown(f"managed policy on {name}",
                      lambda p=p: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]), "NoSuchEntity")
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(lambda: _teardown(f"role {name}", _drop, "NoSuchEntity"))
    return arn


def _cluster(ctx, name: str) -> str:
    """A cluster; its cleanup stops every task first and retries through busy attachments."""
    ecs = ctx.client("ecs")
    arn = ecs.create_cluster(clusterName=name, tags=[{"key": k, "value": v} for k, v in _TAGS.items()])[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _retry_teardown(
        f"cluster {name}", lambda: ecs.delete_cluster(cluster=name),
        ("UpdateInProgressException", "ClusterContainsTasksException")))
    ctx.on_cleanup(lambda: _teardown(f"tasks in {name}", lambda: _stop_all_tasks(ctx, name),
                                      "ClusterNotFoundException"))
    return arn


def _stop_all_tasks(ctx, cluster: str) -> None:
    ecs = ctx.client("ecs")
    for arn in ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING").get("taskArns", []):
        try:
            ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise


def _family_cleanup(ctx, family: str) -> None:
    """Register ONCE per family: deregister every ACTIVE revision, then delete the INACTIVE ones."""
    ecs = ctx.client("ecs")

    def _drop() -> None:
        for arn in ecs.list_task_definitions(familyPrefix=family, status="ACTIVE").get("taskDefinitionArns", []):
            ecs.deregister_task_definition(taskDefinition=arn)
        inactive = ecs.list_task_definitions(familyPrefix=family, status="INACTIVE").get("taskDefinitionArns", [])
        if inactive:
            ecs.delete_task_definitions(taskDefinitions=inactive[:10])

    ctx.on_cleanup(lambda: _teardown(f"task definition family {family}", _drop))


def _container(env: dict | None = None) -> dict:
    return {"name": "CodeTestContainer", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "essential": True, "command": ["sleep", "600"],
            "environment": [{"name": k, "value": v} for k, v in (env or {}).items()]}


def _register(ctx, family: str, role_arn: str | None = None) -> dict:
    kwargs = {}
    if role_arn:
        kwargs.update(taskRoleArn=role_arn, executionRoleArn=role_arn)
    return ctx.client("ecs").register_task_definition(
        family=family, cpu="256", memory="512", networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        runtimePlatform={"cpuArchitecture": "ARM64", "operatingSystemFamily": "LINUX"},
        containerDefinitions=[_container()], **kwargs)["taskDefinition"]


def _rule(ctx, name: str, **kwargs) -> str:
    """A rule on the default bus; its cleanup removes every target before the delete."""
    ev = ctx.client("events")
    arn = ev.put_rule(Name=name, Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()], **kwargs)["RuleArn"]

    def _drop() -> None:
        ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=name).get("Targets", [])]
        if ids:
            ev.remove_targets(Rule=name, Ids=ids)
        ev.delete_rule(Name=name)

    ctx.on_cleanup(lambda: _teardown(f"rule {name}", _drop, "ResourceNotFoundException"))
    return arn


def _ecs_target(tid: str, cluster_arn: str, role_arn: str, td_arn: str, net, *,
                assign_public_ip: str = "ENABLED", marker: str | None = None) -> dict:
    target = {"Id": tid, "Arn": cluster_arn, "RoleArn": role_arn, "EcsParameters": {
        "TaskDefinitionArn": td_arn, "LaunchType": "FARGATE", "PlatformVersion": "LATEST",
        "NetworkConfiguration": {"awsvpcConfiguration": {
            "Subnets": [net.subnet_ids[0]], "SecurityGroups": [net.security_group_id],
            "AssignPublicIp": assign_public_ip}}}}
    if marker is not None:
        target["Input"] = json.dumps({"containerOverrides": [{"name": "CodeTestContainer", "environment": [
            {"name": "SIM2REAL_TARGET", "value": marker}]}]})
    return target


def _events_role(ctx, name: str, pass_role_arn: str) -> str:
    """The estate's EventBridge role: ecs:RunTask on * and iam:PassRole on the task role only."""
    arn = _role(ctx, name, "events.amazonaws.com", max_session_s=3600)
    ctx.client("iam").put_role_policy(RoleName=name, PolicyName="EventBridgeRoleDefaultPolicy",
                                      PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                                          {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": "*"},
                                          {"Effect": "Allow", "Action": "iam:PassRole", "Resource": pass_role_arn}]}))
    return arn


def _launched(ctx, cluster: str) -> dict:
    """marker -> the task description, for every task (running or stopped) carrying a marker."""
    ecs = ctx.client("ecs")
    arns = []
    for status in ("RUNNING", "STOPPED"):
        arns += ecs.list_tasks(cluster=cluster, desiredStatus=status).get("taskArns", [])
    out: dict = {}
    for i in range(0, len(arns), 100):
        for task in ecs.describe_tasks(cluster=cluster, tasks=arns[i:i + 100]).get("tasks", []):
            for o in task.get("overrides", {}).get("containerOverrides", []):
                for e in o.get("environment", []):
                    if e["name"] == "SIM2REAL_TARGET":
                        out.setdefault(e["value"], []).append(task)
    return out


def _eni_attachment(task: dict) -> dict | None:
    for att in task.get("attachments", []):
        if att.get("type") == "ElasticNetworkInterface":
            return att
    return None


def _await_attached(ctx, cluster: str, task_arn: str) -> dict:
    """The task once its ENI attachment reaches a terminal attach state. RAISES on timeout."""
    ecs = ctx.client("ecs")
    deadline = time.monotonic() + _ATTACH_DEADLINE_S
    while True:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        att = _eni_attachment(task)
        if att is not None and att.get("status") in ("ATTACHED", "DELETED", "FAILED"):
            assert att["status"] == "ATTACHED", (
                f"ENI attachment for task {task_arn} ended {att['status']!r} instead of ATTACHED: {att!r}"
            )
            return task
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"task {task_arn} ENI never reached ATTACHED within {_ATTACH_DEADLINE_S}s: "
                f"{task.get('attachments')!r}"
            )
        time.sleep(5)


def _eni_id(task: dict) -> str:
    att = _eni_attachment(task)
    assert att is not None, f"task carries no ElasticNetworkInterface attachment: {task.get('attachments')!r}"
    details = {d["name"]: d.get("value") for d in att.get("details", [])}
    eni_id = details.get("networkInterfaceId") or ""
    assert eni_id.startswith("eni-"), f"networkInterfaceId has the wrong shape: {eni_id!r}"
    return eni_id


def _eni_public_ip(ec2, eni_id: str) -> str | None:
    """EC2's own record of *eni_id*'s public IP, or None if it has none."""
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return eni.get("Association", {}).get("PublicIp")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
