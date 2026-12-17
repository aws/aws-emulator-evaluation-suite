"""managed-instances-job-definition-with-container-properties-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-job-definition-with-container-properties-rejected"
GROUP = "job-definition"
SERVICES = ["batch", "iam"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1c4790c50f55b2e7b1640de5c0f064f76065d52f81182763b54f968853fc34a3"
)
_TAG = {"sim2real": "mi-shape"}
_RESOURCES = [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "1024"}]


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
    """A task execution role of the check's own, allowed only to write container logs."""
    name = ctx.unique_name("sim2real-mi-shape-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="logs", PolicyDocument=json.dumps(policy))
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
    """A MANAGED_INSTANCES job definition given containerProperties instead of ecsProperties is
    refused and stores nothing, while the same container under ecsProperties registers.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_RegisterJobDefinition.html
    """
    batch = ctx.client("batch")
    exec_arn = _execution_role(ctx, ctx.client("iam"))
    name = ctx.unique_name("sim2real-mi-shape-")
    common = dict(jobDefinitionName=name, type="container",
                  platformCapabilities=["MANAGED_INSTANCES"], tags=dict(_TAG))

    def refused_register():
        got = batch.register_job_definition(
            containerProperties={"image": _IMAGE, "command": ["echo", "one"],
                                 "executionRoleArn": exec_arn, "resourceRequirements": _RESOURCES},
            **common)
        # Registered after all: deregister it, and still fail on the success.
        ctx.on_cleanup(_guarded(lambda arn=got["jobDefinitionArn"]: _deregister(batch, arn)))
        return got

    code, message, request_id = _refusal(refused_register)
    # The message carries the id of the request that was refused.
    expected = ("ClientException", "Error executing request, Exception : Cannot use ECS "
                f"containerProperties for MANAGED_INSTANCES, RequestId: {request_id}")
    assert (code, message) == expected, (
        f"containerProperties on MANAGED_INSTANCES was refused with {(code, message)!r}"
    )
    stored = _definitions(batch, name)
    assert stored == [], f"the refused registration stored {len(stored)} revision(s) under its name"

    accepted = batch.register_job_definition(
        ecsProperties={"taskProperties": [{"executionRoleArn": exec_arn, "containers": [
            {"name": "only", "image": _IMAGE, "command": ["echo", "one"],
             "resourceRequirements": _RESOURCES}]}]},
        **common)
    ctx.on_cleanup(_guarded(lambda arn=accepted["jobDefinitionArn"]: _deregister(batch, arn)))
    assert accepted["revision"] == 1, (
        f"the first accepted registration answered revision {accepted['revision']!r}"
    )
    arn_form = rf"arn:[^:]+:batch:{re.escape(ctx.region)}:{ctx.account}:job-definition/{re.escape(name)}:1"
    assert re.fullmatch(arn_form, accepted["jobDefinitionArn"]), (
        "the accepted registration answered a jobDefinitionArn that is not this name's revision 1 "
        "in this account and Region"
    )

    def summary(rows: list[dict]) -> list[tuple]:
        return [(jd["revision"], jd["status"], jd.get("platformCapabilities"),
                 sorted(k for k in ("containerProperties", "ecsProperties") if k in jd)) for jd in rows]

    end = time.monotonic() + 60
    while True:
        everything = _definitions(batch, name)
        listed = [jd for jd in everything if jd["status"] == "ACTIVE"]
        if listed:
            break
        assert time.monotonic() < end, (
            f"the accepted revision never listed ACTIVE within 60 s; the name lists {summary(everything)!r}"
        )
        time.sleep(2)
    # Read once the accepted revision is visible: every revision under the name, any status, is
    # that one, so the refused request stored nothing that surfaced later either.
    assert summary(everything) == [(1, "ACTIVE", ["MANAGED_INSTANCES"], ["ecsProperties"])], (
        f"the revisions under the name read {summary(everything)!r}"
    )
    names = [c["name"] for c in everything[0]["ecsProperties"]["taskProperties"][0]["containers"]]
    assert names == ["only"], f"the stored containers are named {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
