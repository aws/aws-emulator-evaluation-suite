"""managed-instances-job-definition-keeps-main-and-sidecar-containers."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-job-definition-keeps-main-and-sidecar-containers"
GROUP = "job-definition"
SERVICES = ["batch", "iam"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1c4790c50f55b2e7b1640de5c0f064f76065d52f81182763b54f968853fc34a3"
)
_TAG = {"sim2real": "mi-sidecar"}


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
    name = ctx.unique_name("sim2real-mi-exec-")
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


def _container(name: str, essential: bool, vcpu: str, memory: str) -> dict:
    return {
        "name": name,
        "image": _IMAGE,
        "command": ["echo", name],
        "essential": essential,
        "resourceRequirements": [{"type": "VCPU", "value": vcpu},
                                 {"type": "MEMORY", "value": memory}],
    }


def _revisions(batch, name: str, status: str) -> dict[int, dict]:
    found: dict[int, dict] = {}
    for page in batch.get_paginator("describe_job_definitions").paginate(
            jobDefinitionName=name, status=status):
        for jd in page["jobDefinitions"]:
            found[jd["revision"]] = jd
    return found


def _settle(read, ok, what: str, cap_s: float = 60.0):
    """Re-read until ``ok`` holds; raise naming the last read when the cap passes."""
    end = time.monotonic() + cap_s
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what} never held; last read {last!r}")
        time.sleep(2)


def _deregister(batch, arn: str) -> None:
    """Deregister one revision unless a read shows it already INACTIVE."""
    held = batch.describe_job_definitions(jobDefinitions=[arn])["jobDefinitions"]
    if held and held[0]["status"] == "ACTIVE":
        batch.deregister_job_definition(jobDefinition=arn)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A MANAGED_INSTANCES job definition holds a main and a sidecar container in one task, each
    with its own name, essential flag and resources, across revisions and through deregistration.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/create-job-definition-ecs-managed-instances.html
    """
    batch = ctx.client("batch")
    iam = ctx.client("iam")
    exec_arn = _execution_role(ctx, iam)
    name = ctx.unique_name("sim2real-mi-sidecar-")

    def register(sidecar_memory: str) -> dict:
        return batch.register_job_definition(
            jobDefinitionName=name, type="container", platformCapabilities=["MANAGED_INSTANCES"],
            ecsProperties={"taskProperties": [{
                "executionRoleArn": exec_arn,
                "containers": [_container("main", True, "2", "4096"),
                               _container("sidecar", False, "1", sidecar_memory)],
            }]},
            tags=dict(_TAG),
        )

    def assert_arn(answer: dict, rev: int) -> None:
        arn = answer["jobDefinitionArn"]
        form = rf"arn:[^:]+:batch:{re.escape(ctx.region)}:{ctx.account}:job-definition/{re.escape(name)}:{rev}"
        assert re.fullmatch(form, arn), (
            f"registration {rev} answered a jobDefinitionArn that is not this name's revision {rev} in this "
            f"account and Region ({arn.count(':')} colons, ends {arn.rsplit(':', 1)[-1]!r})"
        )

    first = register("512")
    ctx.on_cleanup(_guarded(lambda arn=first["jobDefinitionArn"]: _deregister(batch, arn)))
    assert_arn(first, 1)
    assert (first["jobDefinitionName"], first["revision"]) == (name, 1), (
        f"the first registration answered {first['jobDefinitionName']!r} revision {first['revision']!r}"
    )

    held = _settle(lambda: _revisions(batch, name, "ACTIVE"), lambda r: 1 in r,
                   "revision 1 listed ACTIVE")[1]
    assert held["platformCapabilities"] == ["MANAGED_INSTANCES"], (
        f"the stored platform capabilities read {held.get('platformCapabilities')!r}"
    )
    tasks = held["ecsProperties"]["taskProperties"]
    assert len(tasks) == 1, f"the definition stores {len(tasks)} task properties, expected 1"
    containers = tasks[0]["containers"]
    shape = [(c["name"], c["essential"], sorted((r["type"], r["value"]) for r in c["resourceRequirements"]))
             for c in containers]
    assert shape == [
        ("main", True, [("MEMORY", "4096"), ("VCPU", "2")]),
        ("sidecar", False, [("MEMORY", "512"), ("VCPU", "1")]),
    ], f"the stored containers read {shape!r}"
    assert [c["image"] for c in containers] == [_IMAGE, _IMAGE], (
        f"the stored images read {[c['image'] for c in containers]!r}"
    )
    assert tasks[0]["executionRoleArn"] == exec_arn, "the stored execution role is not the one registered"

    second = register("1024")
    ctx.on_cleanup(_guarded(lambda arn=second["jobDefinitionArn"]: _deregister(batch, arn)))
    assert_arn(second, 2)
    assert second["revision"] == 2, f"re-registering the name answered revision {second['revision']!r}"
    both = _settle(lambda: _revisions(batch, name, "ACTIVE"), lambda r: {1, 2} <= set(r),
                   "revisions 1 and 2 listed ACTIVE")
    sidecar_memory = {
        rev: next(r["value"] for r in jd["ecsProperties"]["taskProperties"][0]["containers"][1]
                  ["resourceRequirements"] if r["type"] == "MEMORY")
        for rev, jd in both.items()
    }
    assert sidecar_memory == {1: "512", 2: "1024"}, (
        f"each revision should keep its own sidecar memory; read {sidecar_memory!r}"
    )

    batch.deregister_job_definition(jobDefinition=first["jobDefinitionArn"])
    gone = _settle(lambda: batch.describe_job_definitions(
        jobDefinitions=[first["jobDefinitionArn"]])["jobDefinitions"],
        lambda r: bool(r) and r[0]["status"] == "INACTIVE", "revision 1 INACTIVE")
    assert len(gone[0]["ecsProperties"]["taskProperties"][0]["containers"]) == 2, (
        "the deregistered revision no longer reads both containers"
    )
    active = _settle(lambda: _revisions(batch, name, "ACTIVE"), lambda r: 1 not in r,
                     "revision 1 leaving the ACTIVE listing")
    assert sorted(active) == [2], f"after deregistering revision 1 the ACTIVE revisions are {sorted(active)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
