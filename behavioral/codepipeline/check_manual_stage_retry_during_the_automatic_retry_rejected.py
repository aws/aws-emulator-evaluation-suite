"""manual-stage-retry-during-the-automatic-retry-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "manual-stage-retry-during-the-automatic-retry-rejected"
GROUP = "stage-retry"
SERVICES = ["codepipeline"]

_OBJECT = "in/release.zip"
_STAGE = "Signoff"
_ACTION = "Owner"
_DONE = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}
_RUN_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it returned {answer!r}")


def _purge(s3, bucket: str) -> None:
    """Delete all versions and markers in ``bucket`` and then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _store(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cpmanual-").lower()
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda b=bucket: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("release.txt", "manual retry input\n")
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=blob.getvalue())
    return bucket


def _service_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-cpmanual-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                       "s3:GetBucketVersioning", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="bucket"), "NoSuchEntity"))
    return arn


def _pipeline(cp, name: str, role_arn: str, bucket: str) -> None:
    body = {
        "name": name,
        "roleArn": role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "pipelineType": "V2",
        "stages": [
            {"name": "Origin", "actions": [{
                "name": "Read",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _OBJECT,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Read"}],
            }]},
            {"name": _STAGE,
             "actions": [{"name": _ACTION, "actionTypeId": {
                 "category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"}}],
             "onFailure": {"result": "RETRY", "retryConfiguration": {"retryMode": "FAILED_ACTIONS"}}},
        ],
    }
    deadline = time.monotonic() + 120
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=body, tags=[{"key": "sim2real", "value": CHECK}])
            return
        except ClientError as exc:
            # A new role is refused until CodePipeline can assume it.
            if (exc.response["Error"]["Code"] != "InvalidStructureException"
                    or "AssumeRole" not in exc.response["Error"]["Message"]
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2 * (attempt + 1), 10))


def _stop_then_delete(cp, name: str) -> None:
    """Abandon any execution still running, then delete the pipeline."""
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for row in page["pipelineExecutionSummaries"]:
            if row["status"] == "InProgress":
                cp.stop_pipeline_execution(
                    pipelineName=name, pipelineExecutionId=row["pipelineExecutionId"],
                    abandon=True, reason="check finished")
    cp.delete_pipeline(name=name)


def _window(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(30.0, min(cap, left - 120))


def _signoff(cp, name: str) -> dict:
    return next(s for s in cp.get_pipeline_state(name=name)["stageStates"]
                if s["stageName"] == _STAGE)


def _await_token(ctx, cp, name: str, run_id, used: set) -> tuple[str, str, dict]:
    """Wait until the approval waits on a token not in ``used`` in ``run_id`` (any, when None)."""
    budget = _window(ctx, 300.0)
    deadline = time.monotonic() + budget
    while True:
        stage = _signoff(cp, name)
        latest = stage.get("latestExecution") or {}
        action = next((a.get("latestExecution") or {} for a in stage.get("actionStates", [])
                       if a["actionName"] == _ACTION), {})
        token = action.get("token")
        if (latest.get("status") == "InProgress" and action.get("status") == "InProgress"
                and token and token not in used
                and (run_id is None or latest.get("pipelineExecutionId") == run_id)):
            return latest["pipelineExecutionId"], token, stage
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the approval never waited on a fresh token within {budget:.0f}s; stage "
                f"{latest.get('status')!r}, action {action.get('status')!r}")
        time.sleep(2)


def _answer(cp, name: str, token: str, status: str) -> None:
    cp.put_approval_result(
        pipelineName=name, stageName=_STAGE, actionName=_ACTION, token=token,
        result={"summary": f"{status} in check", "status": status})


def _outcome(ctx, cp, name: str, run_id: str) -> str:
    budget = _window(ctx, 300.0)
    deadline = time.monotonic() + budget
    while True:
        status = cp.get_pipeline_execution(
            pipelineName=name, pipelineExecutionId=run_id)["pipelineExecution"]["status"]
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still {status!r} after {budget:.0f}s")
        time.sleep(2)


def _retry_once_failed(ctx, cp, name: str, run_id: str) -> str:
    """RetryStageExecution on the failed stage, retried while the failure is still settling."""
    budget = _window(ctx, 60.0)
    deadline = time.monotonic() + budget
    for attempt in range(10):
        try:
            return cp.retry_stage_execution(
                pipelineName=name, stageName=_STAGE, pipelineExecutionId=run_id,
                retryMode="FAILED_ACTIONS")["pipelineExecutionId"]
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "StageNotRetryableException"
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(1 + attempt, 2))
    raise AssertionError("unreachable")


def _approval_runs(ctx, cp, name: str, run_id: str, expected: int) -> list:
    budget = _window(ctx, 120.0)
    deadline = time.monotonic() + budget
    while True:
        statuses, token = [], None
        while True:
            kwargs = {"pipelineName": name, "filter": {"pipelineExecutionId": run_id}}
            if token:
                kwargs["nextToken"] = token
            page = cp.list_action_executions(**kwargs)
            statuses += [d["status"] for d in page["actionExecutionDetails"]
                         if d["stageName"] == _STAGE]
            token = page.get("nextToken")
            if not token:
                break
        if (len(statuses) >= expected and "InProgress" not in statuses) or (
                time.monotonic() > deadline):
            return sorted(statuses)
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """RetryStageExecution is refused with StageNotRetryableException while a stage's automatic retry
    is running; once that retry fails too, the same call reruns the stage as a manual retry.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/stage-retry.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _store(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cpmanual-")
    _pipeline(cp, name, role_arn, bucket)
    ctx.on_cleanup(_teardown(lambda n=name: _stop_then_delete(cp, n), "PipelineNotFoundException"))

    run_id, first, _ = _await_token(ctx, cp, name, None, set())
    assert _RUN_ID.fullmatch(run_id), f"the stage's execution id {run_id!r} is not an id"
    _answer(cp, name, first, "Rejected")
    _, auto, stage = _await_token(ctx, cp, name, run_id, {first})
    meta = stage.get("retryStageMetadata") or {}
    assert meta.get("latestRetryTrigger") == "AutomatedStageRetry", (
        f"the reopened approval carried retry metadata {meta!r}")

    got = _refused(lambda: cp.retry_stage_execution(
        pipelineName=name, stageName=_STAGE, pipelineExecutionId=run_id,
        retryMode="FAILED_ACTIONS"))
    assert got == (
        "StageNotRetryableException",
        f"The stage named {_STAGE} in the {name} pipeline can't be retried now. Either it contains "
        f"no failed actions, the execution '{run_id}' is already superseded, or the pipeline "
        "definition has changed since the action(s) failed.",
    ), f"a manual retry during the automatic one gave {got!r}"
    _, still, after = _await_token(ctx, cp, name, run_id, {first})
    assert still == auto, "the refused manual retry replaced the automatic retry's approval token"
    assert "manualStageRetryAttempt" not in (after.get("retryStageMetadata") or {}), (
        f"the refused manual retry was counted: {after.get('retryStageMetadata')!r}")

    _answer(cp, name, auto, "Rejected")
    failed = _outcome(ctx, cp, name, run_id)
    assert failed == "Failed", f"rejecting the automatic retry left the run {failed!r}"

    again = _retry_once_failed(ctx, cp, name, run_id)
    assert again == run_id, "the manual retry answered a different execution id than it retried"
    _, manual, reopened = _await_token(ctx, cp, name, run_id, {first, auto})
    meta2 = reopened.get("retryStageMetadata") or {}
    assert (meta2.get("manualStageRetryAttempt"), meta2.get("latestRetryTrigger")) == (
        1, "ManualStageRetry"), f"the manually retried stage reported {meta2!r}"
    _answer(cp, name, manual, "Approved")

    final = _outcome(ctx, cp, name, run_id)
    assert final == "Succeeded", f"approving the manual retry left the run {final!r}"
    runs = _approval_runs(ctx, cp, name, run_id, 3)
    assert runs == ["Failed", "Failed", "Succeeded"], (
        f"the approval ran {runs!r}: two rejected attempts and the approved manual retry expected")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
