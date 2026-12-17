"""run-task-without-pass-role-on-its-task-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-without-pass-role-on-its-task-role-rejected"
GROUP = "authorization"
SERVICES = ["ecs", "iam"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux:2023"
    "@sha256:3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_LAUNCHER_POLICY = "launch"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _while_denied(fn, label: str):
    """Repeat ``fn`` while a policy IAM just stored still answers AccessDeniedException."""
    wait = 2.0
    for n in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or n == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 1.7, 15.0)
    raise AssertionError(f"{label} stayed denied")


def _launcher_policy(task_family_arn: str, pass_role_arn: str | None) -> str:
    statements = [
        {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": task_family_arn},
        {"Effect": "Allow", "Action": ["ecs:ListTasks", "ecs:DescribeTasks", "ecs:TagResource"],
         "Resource": "*"},
    ]
    if pass_role_arn:
        statements.append({"Effect": "Allow", "Action": "iam:PassRole", "Resource": pass_role_arn,
                           "Condition": {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}}})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _tasks_of(ecs, cluster: str) -> list:
    """Every task ARN in ``cluster``, whatever its desired status."""
    found = []
    for status in ("RUNNING", "STOPPED"):
        for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus=status):
            found.extend(page["taskArns"])
    return found


def _stop_and_settle(ecs, cluster: str, task_arn: str) -> None:
    """Send StopTask, which a stopped task also accepts, and wait until ECS reports it STOPPED."""
    ecs.stop_task(cluster=cluster, task=task_arn, reason="check teardown")
    _settled(ecs, cluster, task_arn, 300)


def _settled(ecs, cluster: str, task_arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        if task["lastStatus"] == "STOPPED":
            return task
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {task['lastStatus']!r} after {budget_s:.0f} s")
        time.sleep(2)


def _delete_group(ec2, group_id: str) -> None:
    """Delete the group once the task's network interface has released it."""
    wait = 2.0
    for n in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or n == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 1.6, 20.0)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RunTask of a task definition that names a task role is refused to a caller that may run the
    task but not pass that role, and launches nothing; granting iam:PassRole lets the task run.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    sts = ctx.client("sts")
    net = ctx.network()

    cluster = ctx.unique_name("sim2real-xsvc-pr-")
    family = ctx.unique_name("sim2real-xsvc-prtd-")
    task_role = ctx.unique_name("sim2real-xsvc-prtask-")
    launcher = ctx.unique_name("sim2real-xsvc-prrun-")
    session = ctx.unique_name("prrun-")
    iam_tags = [{"Key": "sim2real", "Value": CHECK}]
    ecs_tags = [{"key": "sim2real", "value": CHECK}]

    task_trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ecs-tasks.amazonaws.com"}}]}
    task_role_arn = iam.create_role(RoleName=task_role, AssumeRolePolicyDocument=json.dumps(task_trust),
                                    Tags=iam_tags)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=task_role), "NoSuchEntity"))

    group = ec2.create_security_group(
        GroupName=cluster, Description="sim2real task group without ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": iam_tags}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group))

    ecs.create_cluster(clusterName=cluster, tags=ecs_tags)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
        cpu="256", memory="512", taskRoleArn=task_role_arn, tags=ecs_tags,
        containerDefinitions=[{"name": "probe", "image": _IMAGE, "essential": True,
                               "command": ["sh", "-c", "exit 7"]}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td() -> None:
        ecs.deregister_task_definition(taskDefinition=td_arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[td_arn])["failures"]
        assert failures == [], f"deleting the task definition reported {failures!r}"

    ctx.on_cleanup(_drop_td)

    launcher_trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    launcher_arn = iam.create_role(RoleName=launcher, AssumeRolePolicyDocument=json.dumps(launcher_trust),
                                   Tags=iam_tags)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=launcher), "NoSuchEntity"))
    family_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{family}:*"
    iam.put_role_policy(RoleName=launcher, PolicyName=_LAUNCHER_POLICY,
                        PolicyDocument=_launcher_policy(family_arn, None))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=launcher, PolicyName=_LAUNCHER_POLICY), "NoSuchEntity"
    ))

    creds = None
    for n in range(10):
        try:
            creds = sts.assume_role(RoleArn=launcher_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or n == 9:
                raise
            time.sleep(min(2.0 * 1.7 ** n, 15.0))
    runner = ctx.client("ecs", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    def launch():
        return runner.run_task(
            cluster=cluster, taskDefinition=td_arn, launchType="FARGATE", count=1, tags=ecs_tags,
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": [net.subnet_ids[0]], "securityGroups": [group], "assignPublicIp": "ENABLED"}},
        )

    # Positive control on the same session: its ECS grant is already in force.
    _while_denied(lambda: runner.list_tasks(cluster=cluster), "ListTasks")

    code, message = _refused(launch)
    assert code == "AccessDeniedException", (
        f"RunTask without iam:PassRole on the task role answered code {code!r}"
    )
    assert (message.startswith("User: arn:aws:sts::")
            and " is not authorized to perform: iam:PassRole on resource: arn:aws:iam::" in message
            and message.endswith(" because no identity-based policy allows the iam:PassRole action")), (
        f"RunTask without iam:PassRole on the task role answered message {message!r}"
    )
    assert _tasks_of(ecs, cluster) == [], "the refused RunTask still placed a task in the cluster"

    iam.put_role_policy(RoleName=launcher, PolicyName=_LAUNCHER_POLICY,
                        PolicyDocument=_launcher_policy(family_arn, task_role_arn))
    started = _while_denied(launch, "RunTask once iam:PassRole is granted")
    assert started["failures"] == [] and len(started["tasks"]) == 1, (
        f"RunTask with iam:PassRole reported failures {started['failures']!r}"
    )
    task_arn = started["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stop_and_settle(ecs, cluster, task_arn))

    done = _settled(ecs, cluster, task_arn, 420)
    assert done["taskDefinitionArn"] == td_arn, "the admitted task runs another task definition"
    exits = [c.get("exitCode") for c in done["containers"]]
    assert exits == [7], (
        f"the task's container exit codes are {exits!r} (stop reason {done.get('stoppedReason')!r}), "
        "expected the container's own exit status 7"
    )
    assert _tasks_of(ecs, cluster) == [task_arn], "the cluster holds tasks other than the admitted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
