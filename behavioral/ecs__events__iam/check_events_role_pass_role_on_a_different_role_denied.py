"""events-role-pass-role-on-a-different-role-denied."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-role-pass-role-on-a-different-role-denied"
GROUP = "permission-chain"
SERVICES = ["ecs", "events", "iam"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EventBridge role trusting only events.amazonaws.com grants ecs:RunTask on * and
    iam:PassRole on the task role alone: the policy simulator must evaluate that PassRole as
    ALLOWED and PassRole on any other role as implicitDeny."""
    iam = ctx.client("iam")
    tok = ctx.unique_name("sim2real-ebecs-")
    task_role = _role(ctx, f"{tok}-task", "ecs-tasks.amazonaws.com")
    other_role = _role(ctx, f"{tok}-other", "ecs-tasks.amazonaws.com")
    ev_name = f"{tok}-ev"
    ev_role = _events_role(ctx, ev_name, task_role)
    _family_cleanup(ctx, tok)
    td = _register(ctx, tok, task_role)

    role = iam.get_role(RoleName=ev_name)["Role"]
    assert role["MaxSessionDuration"] == 3600, f"MaxSessionDuration must be 3600, got {role['MaxSessionDuration']!r}"
    principals = [s["Principal"] for s in role["AssumeRolePolicyDocument"]["Statement"]]
    assert principals == [{"Service": "events.amazonaws.com"}], f"trust must name events only, got {principals!r}"
    doc = iam.get_role_policy(RoleName=ev_name, PolicyName="EventBridgeRoleDefaultPolicy")["PolicyDocument"]
    stmts = sorted((s["Action"], s["Resource"]) for s in doc["Statement"])
    assert stmts == [("ecs:RunTask", "*"), ("iam:PassRole", task_role)], f"inline policy reads back {stmts!r}"
    assert (td["taskRoleArn"], td["executionRoleArn"]) == (task_role, task_role), (
        f"the task definition must name the passable role twice, got "
        f"{(td.get('taskRoleArn'), td.get('executionRoleArn'))!r}"
    )

    def _decide(action: str, resource: str) -> str:
        res = iam.simulate_principal_policy(PolicySourceArn=ev_role, ActionNames=[action],
                                            ResourceArns=[resource])["EvaluationResults"]
        assert len(res) == 1, f"one action/resource pair was simulated, got {res!r}"
        return res[0]["EvalDecision"]

    # Positive controls: the two grants the target's RunTask needs.
    assert _decide("iam:PassRole", task_role) == "allowed", "PassRole on the task role must be allowed"
    assert _decide("ecs:RunTask", td["taskDefinitionArn"]) == "allowed", "RunTask must be allowed"
    # The boundary: any other role is not passable.
    got = _decide("iam:PassRole", other_role)
    assert got == "implicitDeny", (
        f"PassRole on a role the policy does not name must be implicitDeny, got {got!r}"
    )


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _quiet(what: str, fn) -> None:
    """A teardown step: swallow only an already-gone resource's not-found code, else raise."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code not in ("NoSuchEntity", "NoSuchBucket"):
            raise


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
