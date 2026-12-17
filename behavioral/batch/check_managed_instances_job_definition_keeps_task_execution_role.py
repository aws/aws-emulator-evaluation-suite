"""managed-instances-job-definition-keeps-task-execution-role."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-job-definition-keeps-task-execution-role"
GROUP = "job-definition"
SERVICES = ["batch"]

_TAGS = {"sim2real": "managed-instances-jobdef"}
_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ecs-tasks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_LOGS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": "*",
        }
    ],
}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx, iam):
    name = ctx.unique_name("sim2real-mi-exec-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "managed-instances-jobdef"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="logs", PolicyDocument=json.dumps(_LOGS))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="logs"), "NoSuchEntity"
        )
    )
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected form: {arn!r}"
    )
    return arn


def _container():
    return {
        "name": "main",
        "image": _IMAGE,
        "command": ["echo", "ok"],
        "essential": True,
        "resourceRequirements": [
            {"type": "VCPU", "value": "1"},
            {"type": "MEMORY", "value": "2048"},
        ],
    }


def _deregister_all(bat, name):
    """Deregister every ACTIVE revision of ``name``."""
    pages = bat.get_paginator("describe_job_definitions").paginate(
        jobDefinitionName=name, status="ACTIVE"
    )
    for page in pages:
        for jd in page["jobDefinitions"]:
            bat.deregister_job_definition(jobDefinition=jd["jobDefinitionArn"])


def _revisions(bat, name):
    pages = bat.get_paginator("describe_job_definitions").paginate(jobDefinitionName=name)
    return {jd["revision"]: jd for page in pages for jd in page["jobDefinitions"]}


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A MANAGED_INSTANCES job definition stores the executionRoleArn given under
    ecsProperties.taskProperties, while legacy containerProperties is refused for that platform.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/ecs-managed-instances-job-definitions.html
    """
    bat = ctx.client("batch")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mi-jd-")
    role_arn = _execution_role(ctx, iam)
    ctx.on_cleanup(lambda: _deregister_all(bat, name))

    legacy = {
        "image": _IMAGE,
        "command": ["echo", "ok"],
        "executionRoleArn": role_arn,
        "resourceRequirements": [
            {"type": "VCPU", "value": "1"},
            {"type": "MEMORY", "value": "2048"},
        ],
    }
    got = _refusal(
        lambda: bat.register_job_definition(
            jobDefinitionName=name,
            type="container",
            platformCapabilities=["MANAGED_INSTANCES"],
            containerProperties=legacy,
            tags=_TAGS,
        )
    )
    code, message = got
    head, _, request_id = message.rpartition(", RequestId: ")
    assert (code, head) == (
        "ClientException",
        "Error executing request, Exception : Cannot use ECS containerProperties for "
        "MANAGED_INSTANCES",
    ), f"containerProperties on a MANAGED_INSTANCES job definition answered {got!r}"
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", request_id), (
        f"the refusal's trailing request id has an unexpected form: {request_id!r}"
    )
    assert _revisions(bat, name) == {}, "the refused registration created a revision"

    made = bat.register_job_definition(
        jobDefinitionName=name,
        type="container",
        platformCapabilities=["MANAGED_INSTANCES"],
        ecsProperties={
            "taskProperties": [{"executionRoleArn": role_arn, "containers": [_container()]}]
        },
        tags=_TAGS,
    )
    arn = made["jobDefinitionArn"]
    assert made["revision"] == 1, f"the first accepted registration was revision {made['revision']!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}:job-definition/"
        rf"{re.escape(name)}:1",
        arn,
    ), f"job definition ARN has an unexpected form: {arn!r}"

    found = bat.describe_job_definitions(jobDefinitions=[arn])["jobDefinitions"]
    assert len(found) == 1, f"describing the job definition by ARN returned {len(found)} entries"
    jd = found[0]
    assert jd.get("status") == "ACTIVE", f"the job definition status was {jd.get('status')!r}"
    assert jd.get("platformCapabilities") == ["MANAGED_INSTANCES"], (
        f"platformCapabilities read back as {jd.get('platformCapabilities')!r}"
    )
    assert "containerProperties" not in jd, (
        f"an ecsProperties definition carries containerProperties: {jd.get('containerProperties')!r}"
    )
    tasks = jd["ecsProperties"]["taskProperties"]
    assert len(tasks) == 1, f"taskProperties read back with {len(tasks)} entries"
    assert tasks[0].get("executionRoleArn") == role_arn, (
        f"the task's executionRoleArn read back as {tasks[0].get('executionRoleArn')!r}"
    )
    containers = tasks[0]["containers"]
    assert [c.get("image") for c in containers] == [_IMAGE], (
        f"the task's container images read back as {[c.get('image') for c in containers]!r}"
    )

    bat.deregister_job_definition(jobDefinition=arn)
    left = ctx.time_left()
    deadline = time.monotonic() + (60 if left is None else max(5.0, min(60, left - 30)))
    while True:
        revisions = _revisions(bat, name)
        assert 1 in revisions, f"revision 1 no longer describes; revisions {sorted(revisions)!r}"
        status = revisions[1].get("status")
        if status == "INACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the deregistered revision stayed {status!r}")
        time.sleep(2)
    assert sorted(revisions) == [1], f"revisions after deregister were {sorted(revisions)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
