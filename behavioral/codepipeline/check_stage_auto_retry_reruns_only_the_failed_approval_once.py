"""stage-auto-retry-reruns-only-the-failed-approval-once."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-auto-retry-reruns-only-the-failed-approval-once"
GROUP = "stage-retry"
SERVICES = ["codepipeline"]

_KEY = "drop/payload.zip"
_STAGE = "Review"
_KEPT = "Legal"
_RETRIED = "Security"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}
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


def _drain_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        batch = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cpretry-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as zf:
        zf.writestr("notes.txt", "stage retry input\n")
    s3.put_object(Bucket=bucket, Key=_KEY, Body=raw.getvalue())
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-cpretry-role-")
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
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                       "s3:GetBucketVersioning", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="store", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="store"), "NoSuchEntity"))
    return arn


def _approval(name: str) -> dict:
    return {
        "name": name,
        "runOrder": 1,
        "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"},
    }


def _make_pipeline(cp, name: str, role_arn: str, bucket: str) -> None:
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "pipelineType": "V2",
        "stages": [
            {"name": "Ingest", "actions": [{
                "name": "Pull",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Pulled"}],
            }]},
            {"name": _STAGE,
             "actions": [_approval(_KEPT), _approval(_RETRIED)],
             "onFailure": {"result": "RETRY", "retryConfiguration": {"retryMode": "FAILED_ACTIONS"}}},
        ],
    }
    deadline = time.monotonic() + 120
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            return
        except ClientError as exc:
            # A new role is refused until CodePipeline can assume it.
            if (exc.response["Error"]["Code"] != "InvalidStructureException"
                    or "AssumeRole" not in exc.response["Error"]["Message"]
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2 * (attempt + 1), 10))


def _abandon_and_delete(cp, name: str) -> None:
    """Stop every execution still in progress, then delete the pipeline."""
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for row in page["pipelineExecutionSummaries"]:
            if row["status"] == "InProgress":
                cp.stop_pipeline_execution(
                    pipelineName=name, pipelineExecutionId=row["pipelineExecutionId"],
                    abandon=True, reason="check finished")
    cp.delete_pipeline(name=name)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(30.0, min(cap, left - 120))


def _review_state(cp, name: str) -> dict:
    stages = cp.get_pipeline_state(name=name)["stageStates"]
    return next(s for s in stages if s["stageName"] == _STAGE)


def _open_tokens(ctx, cp, name: str, execution_id, stale: dict, want: int) -> tuple[str, dict, dict]:
    """Wait until the review stage of ``execution_id`` (any, when None) waits on ``want`` approvals
    whose tokens are not in ``stale``; returns the execution id, waiting tokens and stage state."""
    budget = _budget(ctx, 300.0)
    deadline = time.monotonic() + budget
    while True:
        stage = _review_state(cp, name)
        latest = stage.get("latestExecution") or {}
        waiting = {
            a["actionName"]: a["latestExecution"]["token"]
            for a in stage.get("actionStates", [])
            if (a.get("latestExecution") or {}).get("status") == "InProgress"
            and a["latestExecution"].get("token")
            and a["latestExecution"]["token"] != stale.get(a["actionName"])
        }
        mine = execution_id is None or latest.get("pipelineExecutionId") == execution_id
        if mine and latest.get("status") == "InProgress" and len(waiting) >= want:
            assert all(isinstance(t, str) and t for t in waiting.values()), (
                f"the waiting approvals carried tokens {waiting!r}")
            return latest["pipelineExecutionId"], waiting, stage
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the review stage never waited on a fresh approval within {budget:.0f}s; "
                f"its latest execution was {latest.get('status')!r}")
        time.sleep(2)


def _decide(cp, name: str, action: str, token: str, verdict: str) -> None:
    cp.put_approval_result(
        pipelineName=name, stageName=_STAGE, actionName=action, token=token,
        result={"summary": f"{verdict} by check", "status": verdict})


def _finish(ctx, cp, name: str, execution_id: str) -> str:
    budget = _budget(ctx, 300.0)
    deadline = time.monotonic() + budget
    while True:
        status = cp.get_pipeline_execution(
            pipelineName=name, pipelineExecutionId=execution_id)["pipelineExecution"]["status"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            stage = _review_state(cp, name)
            actions = {a["actionName"]: (a.get("latestExecution") or {}).get("status")
                       for a in stage.get("actionStates", [])}
            raise AssertionError(
                f"the execution was still {status!r} after {budget:.0f}s; review actions {actions!r}, "
                f"retry metadata {stage.get('retryStageMetadata')!r}")
        time.sleep(2)


def _review_runs(ctx, cp, name: str, execution_id: str, expected: int) -> dict:
    """Statuses of each review action's runs in ``execution_id``, once ``expected`` runs settle."""
    budget = _budget(ctx, 120.0)
    deadline = time.monotonic() + budget
    while True:
        runs: dict = {}
        token = None
        while True:
            kwargs = {"pipelineName": name, "filter": {"pipelineExecutionId": execution_id}}
            if token:
                kwargs["nextToken"] = token
            page = cp.list_action_executions(**kwargs)
            for d in page["actionExecutionDetails"]:
                if d["stageName"] == _STAGE:
                    runs.setdefault(d["actionName"], []).append(d["status"])
            token = page.get("nextToken")
            if not token:
                break
        settled = sum(len(v) for v in runs.values()) >= expected and all(
            s != "InProgress" for v in runs.values() for s in v)
        if settled or time.monotonic() > deadline:
            return {k: sorted(v) for k, v in runs.items()}
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A stage set to retry failed actions reruns only a rejected approval, once: approving the rerun
    completes the run, while rejecting it again fails the run with no further attempt.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/stage-retry.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cpretry-")
    _make_pipeline(cp, name, role_arn, bucket)
    ctx.on_cleanup(_teardown(lambda n=name: _abandon_and_delete(cp, n), "PipelineNotFoundException"))

    first, tokens, _ = _open_tokens(ctx, cp, name, None, {}, 2)
    assert _RUN_ID.fullmatch(first), f"the review stage's execution id {first!r} is not an id"
    assert set(tokens) == {_KEPT, _RETRIED}, f"the review stage first waited on {sorted(tokens)!r}"
    _decide(cp, name, _KEPT, tokens[_KEPT], "Approved")
    _decide(cp, name, _RETRIED, tokens[_RETRIED], "Rejected")

    _, rerun, stage = _open_tokens(ctx, cp, name, first, tokens, 1)
    assert set(rerun) == {_RETRIED}, f"the automatic retry reopened {sorted(rerun)!r}"
    meta = stage.get("retryStageMetadata") or {}
    assert (meta.get("autoStageRetryAttempt"), meta.get("latestRetryTrigger")) == (
        1, "AutomatedStageRetry"), f"the retried stage reported retry metadata {meta!r}"
    _decide(cp, name, _RETRIED, rerun[_RETRIED], "Approved")

    status = _finish(ctx, cp, name, first)
    assert status == "Succeeded", f"approving the retried action left the run {status!r}"
    runs = _review_runs(ctx, cp, name, first, 3)
    assert runs == {_KEPT: ["Succeeded"], _RETRIED: ["Failed", "Succeeded"]}, (
        f"the review actions ran {runs!r}; only the rejected one should run again")

    second = cp.start_pipeline_execution(name=name)["pipelineExecutionId"]
    assert _RUN_ID.fullmatch(second), f"StartPipelineExecution returned the id {second!r}"
    _, tokens2, _ = _open_tokens(ctx, cp, name, second, {}, 2)
    assert set(tokens2) == {_KEPT, _RETRIED}, f"the second run waited on {sorted(tokens2)!r}"
    _decide(cp, name, _KEPT, tokens2[_KEPT], "Approved")
    _decide(cp, name, _RETRIED, tokens2[_RETRIED], "Rejected")
    _, rerun2, _ = _open_tokens(ctx, cp, name, second, tokens2, 1)
    assert set(rerun2) == {_RETRIED}, f"the second run's retry reopened {sorted(rerun2)!r}"
    _decide(cp, name, _RETRIED, rerun2[_RETRIED], "Rejected")

    status2 = _finish(ctx, cp, name, second)
    assert status2 == "Failed", f"rejecting the retried action left the run {status2!r}"
    runs2 = _review_runs(ctx, cp, name, second, 3)
    assert runs2 == {_KEPT: ["Succeeded"], _RETRIED: ["Failed", "Failed"]}, (
        f"after the one automatic retry was spent the review actions ran {runs2!r}")
    meta2 = _review_state(cp, name).get("retryStageMetadata") or {}
    assert meta2.get("autoStageRetryAttempt") == 1, (
        f"the failed stage reported {meta2!r}; one automatic attempt is allowed")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
