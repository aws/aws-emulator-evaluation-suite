"""fargate-ecs-target-without-network-configuration-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-ecs-target-without-network-configuration-rejected"
GROUP = "validation"
SERVICES = ["ecs", "events", "iam"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutTargets refuses a LaunchType=FARGATE ECS target that has no NetworkConfiguration with
    ValidationException; the same target with an awsvpc block is accepted, and only it is listed.
    """
    ev = ctx.client("events")
    net = ctx.network()
    tok = ctx.unique_name("sim2real-ebecs-")
    cluster_arn = _cluster(ctx, tok)
    task_role = _role(ctx, f"{tok}-task", "ecs-tasks.amazonaws.com")
    ev_role = _events_role(ctx, f"{tok}-ev", task_role)
    _family_cleanup(ctx, tok)
    td_arn = _register(ctx, tok, task_role)["taskDefinitionArn"]
    _rule(ctx, tok, ScheduleExpression="cron(05 23 27 * ? *)")

    resp = ev.put_targets(Rule=tok, Targets=[_ecs_target("control", cluster_arn, ev_role, td_arn, net)])
    assert resp["FailedEntryCount"] == 0, f"the control target was refused: {resp['FailedEntries']!r}"

    broken = _ecs_target("nonet", cluster_arn, ev_role, td_arn, net)
    del broken["EcsParameters"]["NetworkConfiguration"]
    code, message = _error(lambda: ev.put_targets(Rule=tok, Targets=[broken]))
    assert code == "ValidationException", (
        f"a FARGATE target without NetworkConfiguration must be refused with ValidationException, "
        f"got {code!r}"
    )
    expected_message = f"Parameter NetworkConfiguration must be specified for target {broken['Id']} when launch type is FARGATE"
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"
    ids = sorted(t["Id"] for t in ev.list_targets_by_rule(Rule=tok)["Targets"])
    assert ids == ["control"], f"the refused target must not exist beside the control, got {ids!r}"


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_teardown(fn, retry_codes: tuple[str, ...], *, not_found: tuple[str, ...] = ()) -> None:
    """Retry a delete through a transient refusal; raises if it never clears within the budget."""
    deadline = time.monotonic() + _TEARDOWN_S
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code not in retry_codes or time.monotonic() >= deadline:
                raise
        time.sleep(10)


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
            _teardown(lambda p=p: iam.delete_role_policy(RoleName=name, PolicyName=p), "NoSuchEntity")()
        for p in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
            _teardown(lambda p=p: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                      "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_drop)
    return arn


def _cluster(ctx, name: str, fargate_providers: bool = False) -> str:
    """A cluster; its cleanup stops every task first and retries through busy attachments."""
    ecs = ctx.client("ecs")
    arn = ecs.create_cluster(clusterName=name, tags=[{"key": k, "value": v} for k, v in _TAGS.items()])[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ecs.delete_cluster(cluster=name),
        ("UpdateInProgressException", "ClusterContainsTasksException"),
        not_found=("ClusterNotFoundException",)))
    ctx.on_cleanup(lambda: _stop_all_tasks(ctx, name))
    if fargate_providers:
        ecs.put_cluster_capacity_providers(cluster=name, capacityProviders=["FARGATE", "FARGATE_SPOT"],
                                           defaultCapacityProviderStrategy=[])
    return arn


def _stop_all_tasks(ctx, cluster: str) -> None:
    ecs = ctx.client("ecs")
    try:
        task_arns = ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING").get("taskArns", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundException":
            return
        raise
    for arn in task_arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")


def _family_cleanup(ctx, family: str) -> None:
    """Register ONCE per family: deregister every ACTIVE revision, then delete the INACTIVE ones."""
    ecs = ctx.client("ecs")

    def _drop() -> None:
        for arn in ecs.list_task_definitions(familyPrefix=family, status="ACTIVE").get("taskDefinitionArns", []):
            ecs.deregister_task_definition(taskDefinition=arn)
        inactive = ecs.list_task_definitions(familyPrefix=family, status="INACTIVE").get("taskDefinitionArns", [])
        if inactive:
            ecs.delete_task_definitions(taskDefinitions=inactive[:10])

    ctx.on_cleanup(_drop)


def _container(env: dict | None = None, log_group: str | None = None, region: str | None = None) -> dict:
    cd = {"name": "CodeTestContainer", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
          "essential": True,
          "environment": [{"name": k, "value": v} for k, v in (env or {}).items()]}
    if log_group:
        cd["logConfiguration"] = {"logDriver": "awslogs", "options": {
            "awslogs-group": log_group, "awslogs-region": region, "awslogs-stream-prefix": "scheduled-tests"}}
    return cd


def _register(ctx, family: str, role_arn: str | None = None, env: dict | None = None,
              log_group: str | None = None, cpu: str = "1024", memory: str = "2048") -> dict:
    kwargs = {}
    if role_arn:
        kwargs.update(taskRoleArn=role_arn, executionRoleArn=role_arn)
    return ctx.client("ecs").register_task_definition(
        family=family, cpu=cpu, memory=memory, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        runtimePlatform={"cpuArchitecture": "ARM64", "operatingSystemFamily": "LINUX"},
        containerDefinitions=[_container(env, log_group, ctx.region)], **kwargs)["taskDefinition"]


def _rule(ctx, name: str, **kwargs) -> str:
    """A rule on the default bus; its cleanup removes every target before the delete."""
    ev = ctx.client("events")
    arn = ev.put_rule(Name=name, Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()], **kwargs)["RuleArn"]

    def _drop() -> None:
        ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=name).get("Targets", [])]
        if ids:
            ev.remove_targets(Rule=name, Ids=ids)
        ev.delete_rule(Name=name)

    ctx.on_cleanup(_teardown(_drop, "ResourceNotFoundException"))
    return arn


def _ecs_target(tid: str, cluster_arn: str, role_arn: str, td_arn: str, net, *,
                assign_public_ip: str = "ENABLED", marker: str | None = None) -> dict:
    target = {"Id": tid, "Arn": cluster_arn, "RoleArn": role_arn, "EcsParameters": {
        "TaskDefinitionArn": td_arn, "LaunchType": "FARGATE", "PlatformVersion": "LATEST",
        "NetworkConfiguration": {"awsvpcConfiguration": {
            "Subnets": net.subnet_ids[:1], "SecurityGroups": [net.security_group_id],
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
