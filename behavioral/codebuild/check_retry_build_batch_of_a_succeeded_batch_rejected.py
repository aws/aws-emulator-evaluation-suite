"""retry-build-batch-of-a-succeeded-batch-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-build-batch-of-a-succeeded-batch-rejected"
GROUP = "batch"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_COMPUTE = "BUILD_GENERAL1_SMALL"
_DONE = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# The single leg passes or fails on the variable each batch is started with.
_BUILDSPEC = """version: 0.2
batch:
  build-list:
    - identifier: gate
phases:
  build:
    commands:
      - test "$LEG_VERDICT" = pass
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it answered {answer!r}")


def _until_role_usable(call):
    """Repeat ``call`` while CodeBuild still cannot assume the freshly created role."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "assume" not in err.get("Message", "").lower():
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CodeBuild never accepted the new service role")


def _batch(cb, batch_id: str) -> dict:
    found = cb.batch_get_build_batches(ids=[batch_id])["buildBatches"]
    assert len(found) == 1, f"BatchGetBuildBatches returned {len(found)} batches for one id"
    return found[0]


def _batch_finished(ctx, cb, batch_id: str) -> dict:
    """Read the batch until its status is terminal, within what is left of the budget."""
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 90))
    deadline = time.monotonic() + cap
    while True:
        batch = _batch(cb, batch_id)
        if batch["buildBatchStatus"] in _DONE:
            return batch
        if time.monotonic() > deadline:
            raise AssertionError(f"batch still {batch['buildBatchStatus']!r} after {cap:.0f}s")
        time.sleep(2)


def _end_batch(ctx, cb, batch_id: str) -> None:
    """Stop the batch if it still runs, wait for it to finish, then delete it and its builds."""
    if _batch(cb, batch_id)["buildBatchStatus"] not in _DONE:
        cb.stop_build_batch(id=batch_id)
    _batch_finished(ctx, cb, batch_id)
    cb.delete_build_batch(id=batch_id)


def _rerun_finished(ctx, cb, batch_id: str, old_leg: str) -> dict:
    """Read the retried batch until a new leg build stands for the old one and the batch is done."""
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 90))
    deadline = time.monotonic() + cap
    while True:
        batch = _batch(cb, batch_id)
        if batch["buildBatchStatus"] in _DONE and _leg_build(batch) != old_leg:
            return batch
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no new leg build finished after {cap:.0f}s; batch {batch['buildBatchStatus']!r}")
        time.sleep(2)


def _leg_build(batch: dict) -> str:
    """The ARN of the build currently standing for the ``gate`` leg."""
    legs = [g for g in batch.get("buildGroups", []) if g["identifier"] == "gate"]
    assert len(legs) == 1, f"batch holds {len(legs)} groups named gate"
    return legs[0]["currentBuildSummary"]["arn"]


def _leg_id(ctx, project: str, arn: str) -> str:
    """The build id of a leg build ARN, which must name this Region, account and project."""
    match = re.fullmatch(
        rf"arn:[^:]+:codebuild:{re.escape(ctx.region)}:{ctx.account}:build/"
        rf"({re.escape(project)}:{_UUID})", arn)
    assert match, f"leg build ARN {arn!r} is not a build of project {project!r}"
    return match.group(1)


def _start(ctx, cb, project: str, verdict: str) -> str:
    batch_id = _until_role_usable(lambda: cb.start_build_batch(
        projectName=project,
        environmentVariablesOverride=[{"name": "LEG_VERDICT", "value": verdict,
                                       "type": "PLAINTEXT"}]))["buildBatch"]["id"]
    ctx.on_cleanup(_teardown(lambda: _end_batch(ctx, cb, batch_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(project)}:{_UUID}", batch_id), (
        f"batch id {batch_id!r} is not the project name and a UUID")
    return batch_id


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """RetryBuildBatch refuses a batch that SUCCEEDED and leaves it and its build untouched,
    while a batch whose leg failed is accepted and its leg runs again as a new build.
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    project = ctx.unique_name("sim2real-behav-cbretry-")
    role = ctx.unique_name("sim2real-behav-cbretry-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    project_arn = f"arn:aws:codebuild:{ctx.region}:{ctx.account}:project/{project}"
    permissions = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/codebuild/{project}*"},
        {"Effect": "Allow",
         "Action": ["codebuild:StartBuild", "codebuild:StopBuild", "codebuild:RetryBuild"],
         "Resource": project_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="legs", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="legs"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/codebuild/{project}"))
    created = _until_role_usable(lambda: cb.create_project(
        name=project,
        source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE, "computeType": _COMPUTE,
                     "privilegedMode": False},
        serviceRole=role_arn,
        timeoutInMinutes=10,
        buildBatchConfig={"serviceRole": role_arn, "timeoutInMins": 20,
                          "restrictions": {"maximumBuildsAllowed": 5,
                                           "computeTypesAllowed": [_COMPUTE]}},
        tags=[{"key": "sim2real", "value": CHECK}],
    ))["project"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))
    assert created["arn"] == project_arn, f"project ARN {created['arn']!r}"

    passed_id = _start(ctx, cb, project, "pass")
    passed = _batch_finished(ctx, cb, passed_id)
    assert passed["buildBatchStatus"] == "SUCCEEDED", (
        f"the passing batch ended {passed['buildBatchStatus']!r}")
    passed_leg = _leg_build(passed)
    _leg_id(ctx, project, passed_leg)

    code, msg = _refusal(lambda: cb.retry_build_batch(id=passed_id, retryType="RETRY_FAILED_BUILDS"))
    assert code == "InvalidInputException", f"retry of a succeeded batch refused with {code!r}: {msg!r}"
    assert msg == "Can only retry a failed build batch", f"refusal message {msg!r}"
    code, msg = _refusal(lambda: cb.retry_build_batch(id=passed_id, retryType="RETRY_ALL_BUILDS"))
    assert (code, msg) == ("InvalidInputException", "Can only retry a failed build batch"), (
        f"RETRY_ALL_BUILDS on a succeeded batch answered {code!r}: {msg!r}")
    after = _batch(cb, passed_id)
    assert after["buildBatchStatus"] == "SUCCEEDED", (
        f"the refused retry left the batch {after['buildBatchStatus']!r}")
    assert _leg_build(after) == passed_leg, "the refused retry replaced the batch's leg build"

    failed_id = _start(ctx, cb, project, "fail")
    failed = _batch_finished(ctx, cb, failed_id)
    assert failed["buildBatchStatus"] == "FAILED", (
        f"the failing batch ended {failed['buildBatchStatus']!r}")
    failed_leg = _leg_build(failed)
    _leg_id(ctx, project, failed_leg)
    retried = cb.retry_build_batch(id=failed_id, retryType="RETRY_FAILED_BUILDS")["buildBatch"]
    assert retried["id"] == failed_id, "RetryBuildBatch answered with another batch id"
    rerun = _rerun_finished(ctx, cb, failed_id, failed_leg)
    assert rerun["buildBatchStatus"] == "FAILED", (
        f"the retried batch, whose leg fails again, ended {rerun['buildBatchStatus']!r}")
    rerun_leg = _leg_build(rerun)
    leg_builds = cb.batch_get_builds(ids=[_leg_id(ctx, project, rerun_leg)])["builds"]
    assert len(leg_builds) == 1 and leg_builds[0]["buildStatus"] == "FAILED", (
        f"the retried leg build reads {[b['buildStatus'] for b in leg_builds]!r}")
    variables = {v["name"]: v["value"] for v in leg_builds[0]["environment"]["environmentVariables"]}
    assert variables.get("LEG_VERDICT") == "fail", (
        f"the retried leg ran with LEG_VERDICT {variables.get('LEG_VERDICT')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
