"""agent-endpoint-refuses-protection-over-2880-minutes-and-accepts-2880."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-endpoint-refuses-protection-over-2880-minutes-and-accepts-2880"
GROUP = "task-protection"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux:2023"
    "@sha256:2a72550bb0fa21f562db34ad3ed2813f388a20a82cb38fafa9f040078f1cda76"
)
_TAGS = [{"key": "sim2real", "value": "agent-protection-limit"}]

# Inside the task: ask the agent for 2881 minutes, then confirm the task is still unprotected,
# then ask for 2880. Any deviation is written back as a small protection period instead, so the
# period the API later reports says which step went wrong (status code, 3, 4 or 5).
_SCRIPT = r"""
u="$ECS_AGENT_URI/task-protection/v1/state"
put() { curl -s -o /tmp/body -w '%{http_code}' -X PUT -H 'Content-Type: application/json' --data "$1" "$u"; }
n=0
while :; do
  s=$(put '{"ProtectionEnabled":true,"ExpiresInMinutes":2881}')
  b=$(cat /tmp/body)
  case "$b" in *AccessDenied*) ;; *) break ;; esac
  n=$((n+1)); [ "$n" -ge 12 ] && break
  sleep 5
done
m=2880
case "$b" in *'"Message":"expiresInMinutes must be at most 2880"'*) ;; *) m=4 ;; esac
case "$b" in *'"Code":"InvalidParameterException"'*) ;; *) m=3 ;; esac
[ "$s" = "400" ] || m=$s
g=$(curl -s "$u")
case "$g" in *'"ProtectionEnabled":false'*) ;; *) [ "$m" = "2880" ] && m=5 ;; esac
put "{\"ProtectionEnabled\":true,\"ExpiresInMinutes\":$m}" >/dev/null
sleep 900
"""

_SENTINELS = {
    3: "the agent's refusal body did not carry Code InvalidParameterException",
    4: "the agent's refusal body did not carry the message 'expiresInMinutes must be at most 2880'",
    5: "the agent's state read after the refusal did not report ProtectionEnabled false",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming ``what`` when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_cluster(ecs, cluster: str) -> None:
    """Delete the cluster once its service and tasks have drained."""
    deadline = time.monotonic() + 300
    attempt = 0
    while True:
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            busy = code in ("ClusterContainsServicesException", "ClusterContainsTasksException")
            if not busy or time.monotonic() >= deadline:
                raise
        attempt += 1
        time.sleep(min(2 * attempt, 15))


def _remove_service(ecs, cluster: str, service: str) -> None:
    """Delete the service and wait until it is INACTIVE so its tasks stop before the cluster goes."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """From inside a service task, the agent's scale-in protection endpoint refuses 2881 minutes
    with InvalidParameterException and its message, leaves the task unprotected, then accepts
    2880 minutes, which the API reports as a protection expiring 48 hours out.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-scale-in-protection-endpoint.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()

    cluster = ctx.unique_name("sim2real-agtprot-")
    role = ctx.unique_name("sim2real-agtprot-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "ecs-tasks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "agent-protection-limit"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["ecs:UpdateTaskProtection", "ecs:GetTaskProtection"],
            "Resource": f"arn:aws:ecs:{ctx.region}:{ctx.account}:task/{cluster}/*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="task-protection", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="task-protection"), "NoSuchEntity"
    ))

    ecs.create_cluster(clusterName=cluster, tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_cluster(ecs, cluster))

    family = ctx.unique_name("sim2real-agtprot-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        taskRoleArn=role_arn,
        containerDefinitions=[{
            "name": "worker",
            "image": _IMAGE,
            "essential": True,
            "command": ["sh", "-c", _SCRIPT],
        }],
        tags=_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(
        lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]), "ClientException"
    ))
    ctx.on_cleanup(_teardown(lambda: ecs.deregister_task_definition(taskDefinition=td_arn)))

    service = ctx.unique_name("sim2real-agtprot-svc-")
    ecs.create_service(
        cluster=cluster,
        serviceName=service,
        taskDefinition=td_arn,
        desiredCount=1,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1],
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED",
        }},
        tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _remove_service(ecs, cluster, service))

    def _running_task():
        arns = ecs.list_tasks(cluster=cluster, serviceName=service)["taskArns"]
        if not arns:
            return None
        running = [t["taskArn"] for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
                   if t["lastStatus"] == "RUNNING"]
        return running[0] if running else None

    task_arn = _wait_for(_running_task, bool, budget_s=300, what="a RUNNING service task")

    def _protection():
        return ecs.get_task_protection(cluster=cluster, tasks=[task_arn])["protectedTasks"][0]

    got = _wait_for(_protection, lambda p: p["protectionEnabled"], budget_s=240,
                    what="protection set from inside the task")
    now = datetime.now(timezone.utc)
    minutes = (got["expirationDate"] - now).total_seconds() / 60
    if minutes < 60:
        sentinel = round(minutes)
        reason = _SENTINELS.get(sentinel, f"the agent answered the 2881-minute request with HTTP {sentinel}")
        raise AssertionError(f"in-task step failed: {reason} (protection period about {minutes:.1f} min)")
    assert 2870 <= minutes <= 2881, (
        f"protection set to 2880 minutes through the agent expires {minutes:.1f} min from now, "
        f"expected about 2880"
    )

    # The agent's answer and the API's answer to the same over-limit request agree.
    refused = _refusal(lambda: ecs.update_task_protection(
        cluster=cluster, tasks=[task_arn], protectionEnabled=True, expiresInMinutes=2881
    ))
    expected = ("InvalidParameterException", "expiresInMinutes must be at most 2880")
    assert refused == expected, f"UpdateTaskProtection with 2881 minutes: {refused!r}, expected {expected!r}"
    after = _protection()
    assert after["protectionEnabled"] is True and after["expirationDate"] == got["expirationDate"], (
        f"the refused request changed the protection: before {got!r}, after {after!r}"
    )

    cleared = ecs.update_task_protection(cluster=cluster, tasks=[task_arn], protectionEnabled=False)
    assert not cleared["failures"], f"clearing protection reported failures {cleared['failures']!r}"
    final = _wait_for(_protection, lambda p: p["protectionEnabled"] is False, budget_s=60,
                      what="protection cleared through the API")
    assert final.get("expirationDate") is None, (
        f"an unprotected task still reports an expiration date: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
