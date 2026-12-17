"""managed-instances-job-definition-without-essential-container-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-job-definition-without-essential-container-rejected"
GROUP = "job-definition"
SERVICES = ["batch", "iam"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1c4790c50f55b2e7b1640de5c0f064f76065d52f81182763b54f968853fc34a3"
)
_TAG = {"sim2real": "mi-essential"}


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the error ``fn`` raises; a success raises, naming it."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the call was expected to be refused but answered {got!r}")


def _guarded(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _execution_role(ctx, iam) -> str:
    """An ECS task execution role of the check's own, allowed only to write its container logs."""
    name = ctx.unique_name("sim2real-mi-ess-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs_only = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="logs", PolicyDocument=json.dumps(logs_only))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=name, PolicyName="logs"),
                            "NoSuchEntity"))
    return arn


def _definitions(batch, name: str) -> list[dict]:
    out: list[dict] = []
    for page in batch.get_paginator("describe_job_definitions").paginate(jobDefinitionName=name):
        out.extend(page["jobDefinitions"])
    return out


def _deregister(batch, arn: str) -> None:
    """Deregister one revision unless a read shows it already INACTIVE."""
    held = batch.describe_job_definitions(jobDefinitions=[arn])["jobDefinitions"]
    if held and held[0]["status"] == "ACTIVE":
        batch.deregister_job_definition(jobDefinition=arn)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A MANAGED_INSTANCES job definition whose containers are all non-essential is refused and
    stores nothing; marking the main container essential makes the same definition register.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_TaskContainerProperties.html
    """
    batch = ctx.client("batch")
    iam = ctx.client("iam")
    exec_arn = _execution_role(ctx, iam)
    name = ctx.unique_name("sim2real-mi-ess-")

    def request(main_essential: bool) -> dict:
        containers = [
            {"name": "main", "image": _IMAGE, "command": ["echo", "main"],
             "essential": main_essential,
             "resourceRequirements": [{"type": "VCPU", "value": "1"},
                                      {"type": "MEMORY", "value": "2048"}]},
            {"name": "helper", "image": _IMAGE, "command": ["echo", "helper"],
             "essential": False,
             "resourceRequirements": [{"type": "VCPU", "value": "1"},
                                      {"type": "MEMORY", "value": "512"}]},
        ]
        return dict(jobDefinitionName=name, type="container",
                    platformCapabilities=["MANAGED_INSTANCES"],
                    ecsProperties={"taskProperties": [{"executionRoleArn": exec_arn,
                                                       "containers": containers}]},
                    tags=dict(_TAG))

    def refused_register():
        got = batch.register_job_definition(**request(False))
        # Registered after all: deregister it, and still fail on the success.
        ctx.on_cleanup(_guarded(lambda arn=got["jobDefinitionArn"]: _deregister(batch, arn)))
        return got

    code, message, request_id = _refusal(refused_register)
    # The message carries the id of the request that was refused.
    expected = ("ClientException", "Error executing request, Exception : At least one container "
                f"must be set as essential, RequestId: {request_id}")
    assert (code, message) == expected, (
        f"a task with no essential container was refused with {(code, message)!r}"
    )
    stored = _definitions(batch, name)
    assert stored == [], f"the refused registration stored {len(stored)} revision(s) under its name"

    accepted = batch.register_job_definition(**request(True))
    ctx.on_cleanup(_guarded(lambda arn=accepted["jobDefinitionArn"]: _deregister(batch, arn)))
    assert accepted["revision"] == 1, (
        f"the first accepted registration answered revision {accepted['revision']!r}; "
        "the refused request should not have used a revision"
    )
    end = time.monotonic() + 60
    while True:
        listed = [jd for jd in _definitions(batch, name) if jd["status"] == "ACTIVE"]
        if listed or time.monotonic() > end:
            break
        time.sleep(2)
    assert [jd["revision"] for jd in listed] == [1], (
        f"the ACTIVE revisions under the name read {[jd['revision'] for jd in listed]!r}"
    )
    flags = [(c["name"], c["essential"])
             for c in listed[0]["ecsProperties"]["taskProperties"][0]["containers"]]
    assert flags == [("main", True), ("helper", False)], f"the stored essential flags read {flags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
