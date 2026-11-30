"""rule-and-task-definition-lookup-from-another-region-rejected."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-and-task-definition-lookup-from-another-region-rejected"
GROUP = "region-scope"
SERVICES = ["ecs", "events", "iam"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule, cluster and task definition created in the home region are not found from a second
    region (not-found errors, empty lists, cluster MISSING); every lookup succeeds at home.
    """
    net = _network(ctx)
    tok = ctx.unique_name("sim2real-ebecs-")
    # Any second default-enabled region will do; two literals so the pair never collapses to one.
    other = "us-west-2" if ctx.region != "us-west-2" else "us-east-2"
    cluster_arn = _cluster(ctx, tok)
    task_role = _role(ctx, f"{tok}-task", "ecs-tasks.amazonaws.com")
    ev_role = _events_role(ctx, f"{tok}-ev", task_role)
    _family_cleanup(ctx, tok)
    td_arn = _register(ctx, tok, task_role)["taskDefinitionArn"]
    _rule(ctx, tok, ScheduleExpression="cron(05 23 27 * ? *)")
    resp = ctx.client("events").put_targets(Rule=tok, Targets=[_ecs_target("t", cluster_arn, ev_role, td_arn, net)])
    assert resp["FailedEntryCount"] == 0, f"PutTargets rejected the target: {resp['FailedEntries']!r}"

    home_ev, home_ecs = ctx.client("events"), ctx.client("ecs")
    far_ev, far_ecs = ctx.client("events", region=other), ctx.client("ecs", region=other)

    # Positive control: every lookup answers at home.
    assert home_ev.describe_rule(Name=tok)["Name"] == tok, "the rule must describe in the home region"
    assert [r["Name"] for r in home_ev.list_rules(NamePrefix=tok)["Rules"]] == [tok], "home ListRules"
    assert home_ecs.list_task_definitions(familyPrefix=tok)["taskDefinitionArns"] == [td_arn], "home list"
    home_cl = home_ecs.describe_clusters(clusters=[tok])["clusters"]
    assert [c["clusterArn"] for c in home_cl] == [cluster_arn], f"home DescribeClusters: {home_cl!r}"

    code, message = _error(lambda: far_ev.describe_rule(Name=tok))
    assert code == "ResourceNotFoundException", f"DescribeRule in {other} must not find the rule, got {code!r}"
    expected = f"Rule {tok} does not exist on EventBus default."
    assert message == expected, f"DescribeRule in {other}: expected message {expected!r}, got {message!r}"
    far_rules = far_ev.list_rules(NamePrefix=tok)["Rules"]
    assert far_rules == [], f"ListRules in {other} must be empty, got {far_rules!r}"
    far_tds = far_ecs.list_task_definitions(familyPrefix=tok)["taskDefinitionArns"]
    assert far_tds == [], f"ListTaskDefinitions in {other} must be empty, got {far_tds!r}"
    far_cl = far_ecs.describe_clusters(clusters=[tok])
    assert far_cl["clusters"] == [] and [f.get("reason") for f in far_cl["failures"]] == ["MISSING"], (
        f"DescribeClusters in {other} must report the cluster MISSING, got {far_cl!r}"
    )
    code, message = _error(lambda: far_ecs.describe_task_definition(taskDefinition=td_arn))
    assert code == "InvalidParameterException", (
        f"DescribeTaskDefinition in {other} on a {ctx.region} ARN must be refused, got {code!r}"
    )
    expected = "Invalid task definition: Invalid Region in ARN"
    assert message == expected, (
        f"DescribeTaskDefinition in {other}: expected message {expected!r}, got {message!r}"
    )


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _quiet(what: str, fn) -> None:
    """A teardown step: raises unless the resource is already gone."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code not in ("NoSuchEntity", "NoSuchBucket"):
            raise RuntimeError(f"{what}: {code}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _retry_teardown(what: str, fn, retry_codes) -> None:
    """Retry a delete through a transient refusal (ENIs detaching, attachments updating)."""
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
                break
        time.sleep(10)
    raise RuntimeError(f"could not delete {what}: {code}")


def _network(ctx) -> dict:
    """The shared network's first network subnet and its default security group.

    Nothing is created; the default security group cannot be deleted, so no ENI ordering can
    strand it. An account without the shared network fails loudly.
    """
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert len(vpcs) == 1, f"the carve needs the region's shared network; describe_vpcs found {vpcs!r}"
    vpc = vpcs[0]["VpcId"]
    subnets = sorted(s["SubnetId"] for s in ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"])
    assert subnets, f"shared network {vpc!r} has no network subnet"
    sgs = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert len(sgs) == 1, f"shared network {vpc!r} must have exactly one default SG, got {sgs!r}"
    return {"vpc": vpc, "subnet": subnets[0], "sg": sgs[0]["GroupId"]}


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
            _quiet(f"inline policy {p} on {name}", lambda p=p: iam.delete_role_policy(RoleName=name, PolicyName=p))
        for p in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
            _quiet(f"managed policy on {name}",
                   lambda p=p: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]))
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(lambda: _quiet(f"role {name}", _drop))
    return arn


def _cluster(ctx, name: str, fargate_providers: bool = False) -> str:
    """A cluster; its cleanup stops every task first and retries through busy attachments."""
    ecs = ctx.client("ecs")
    arn = ecs.create_cluster(clusterName=name, tags=[{"key": k, "value": v} for k, v in _TAGS.items()])[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _retry_teardown(
        f"cluster {name}", lambda: ecs.delete_cluster(cluster=name),
        ("UpdateInProgressException", "ClusterContainsTasksException")))
    ctx.on_cleanup(lambda: _quiet(f"tasks in {name}", lambda: _stop_all_tasks(ctx, name)))
    if fargate_providers:
        ecs.put_cluster_capacity_providers(cluster=name, capacityProviders=["FARGATE", "FARGATE_SPOT"],
                                           defaultCapacityProviderStrategy=[])
    return arn


def _stop_all_tasks(ctx, cluster: str) -> None:
    ecs = ctx.client("ecs")
    for arn in ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING").get("taskArns", []):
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

    ctx.on_cleanup(lambda: _quiet(f"task definition family {family}", _drop))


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

    ctx.on_cleanup(lambda: _quiet(f"rule {name}", _drop))
    return arn


def _ecs_target(tid: str, cluster_arn: str, role_arn: str, td_arn: str, net: dict, *,
                assign_public_ip: str = "ENABLED", marker: str | None = None) -> dict:
    target = {"Id": tid, "Arn": cluster_arn, "RoleArn": role_arn, "EcsParameters": {
        "TaskDefinitionArn": td_arn, "LaunchType": "FARGATE", "PlatformVersion": "LATEST",
        "NetworkConfiguration": {"awsvpcConfiguration": {
            "Subnets": [net["subnet"]], "SecurityGroups": [net["sg"]], "AssignPublicIp": assign_public_ip}}}}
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
