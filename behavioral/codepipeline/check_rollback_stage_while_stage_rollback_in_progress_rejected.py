"""rollback-stage-while-stage-rollback-in-progress-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rollback-stage-while-stage-rollback-in-progress-rejected"
GROUP = "rollback"
SERVICES = ["codepipeline"]

_STAGE = "Review"
_ACTION = "Signoff"
_SOURCE_KEY = "bundle.zip"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _until(read, done, *, what: str, budget_s: float = 180.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _pending_token(cp, pipeline: str, execution_id: str | None) -> tuple:
    """(execution id, approval token) once the review action waits for a response."""

    def read():
        for stage in cp.get_pipeline_state(name=pipeline)["stageStates"]:
            if stage["stageName"] != _STAGE:
                continue
            owner = (stage.get("latestExecution") or {}).get("pipelineExecutionId")
            for action in stage.get("actionStates", []):
                latest = action.get("latestExecution") or {}
                if latest.get("status") == "InProgress" and latest.get("token"):
                    if execution_id is None or owner == execution_id:
                        return owner, latest["token"]
        return None

    owner, token = _until(read, lambda v: v is not None, what=f"a pending {_STAGE} approval")
    assert isinstance(owner, str) and _UUID.fullmatch(owner), (
        f"the {_STAGE} stage's execution id is not a lowercase UUID: {owner!r}"
    )
    assert isinstance(token, str) and _UUID.fullmatch(token), (
        f"the pending approval token is not a lowercase UUID (length {len(str(token))})"
    )
    return owner, token


def _respond(cp, pipeline: str, token: str, status: str) -> None:
    cp.put_approval_result(
        pipelineName=pipeline, stageName=_STAGE, actionName=_ACTION,
        result={"summary": f"{status} by the check", "status": status}, token=token,
    )


def _finished(cp, pipeline: str, execution_id: str) -> str:
    """The terminal status of one execution."""
    return _until(
        lambda: cp.get_pipeline_execution(
            pipelineName=pipeline, pipelineExecutionId=execution_id
        )["pipelineExecution"]["status"],
        lambda s: s not in ("InProgress", "Stopping"),
        what=f"execution {execution_id} reaching a terminal status",
    )


def _rollback_ids(cp, pipeline: str) -> set:
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline)
    return {
        e["pipelineExecutionId"]
        for page in pages
        for e in page["pipelineExecutionSummaries"]
        if e.get("executionType") == "ROLLBACK"
    }


def _stop_running(cp, pipeline: str) -> None:
    """Abandon every execution of the pipeline that is still running."""
    try:
        pages = list(cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for page in pages:
        for e in page["pipelineExecutionSummaries"]:
            if e["status"] == "InProgress":
                _teardown(
                    lambda i=e["pipelineExecutionId"]: cp.stop_pipeline_execution(
                        pipelineName=pipeline, pipelineExecutionId=i, abandon=True,
                        reason="check teardown",
                    ),
                    "PipelineExecutionNotFoundException", "PipelineNotFoundException",
                )()


def _delete_pipeline(cp, pipeline: str) -> None:
    _teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException")()

    def gone():
        try:
            cp.get_pipeline(name=pipeline)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "PipelineNotFoundException":
                return True
            raise
        return False

    _until(gone, bool, what=f"pipeline {pipeline} disappearing", budget_s=60.0)


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    try:
        pages = list(s3.get_paginator("list_object_versions").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    doomed = [
        {"Key": v["Key"], "VersionId": v["VersionId"]}
        for page in pages
        for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
    ]
    for start in range(0, len(doomed), 1000):
        s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed[start:start + 1000], "Quiet": True})
    _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _source_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cp-rbk-")
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("release.txt", "release candidate\n")
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=archive.getvalue())
    return bucket


def _service_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-cp-rbk-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codepipeline.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket",
            ],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="artifact-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="artifact-access"), "NoSuchEntity"
    ))
    return arn


def _create_pipeline(ctx, cp, role_arn: str, bucket: str) -> str:
    name = ctx.unique_name("sim2real-cp-rbk-")
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "executionMode": "SUPERSEDED",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Bundle",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY, "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "bundle"}],
            }]},
            {"name": _STAGE, "actions": [{
                "name": _ACTION,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"},
            }]},
        ],
    }
    # A freshly created role can be refused until IAM propagates it.
    for attempt in range(8):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_pipeline(cp, name))
    ctx.on_cleanup(lambda: _stop_running(cp, name))
    return name


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """While a stage rollback is still running, a second RollbackStage of that stage is refused
    with UnableToRollbackStageException and starts nothing; once the rollback finishes, the
    identical request is accepted and starts a new rollback execution.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/stage-rollback.html
    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_RollbackStage.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")
    bucket = _source_bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    pipeline = _create_pipeline(ctx, cp, role_arn, bucket)

    # Creating a V2 pipeline starts its first execution; approving it gives the rollback target.
    good_id, token = _pending_token(cp, pipeline, None)
    _respond(cp, pipeline, token, "Approved")
    good_status = _finished(cp, pipeline, good_id)
    assert good_status == "Succeeded", f"the approved execution ended {good_status!r}, not 'Succeeded'"

    bad_id = cp.start_pipeline_execution(name=pipeline)["pipelineExecutionId"]
    assert isinstance(bad_id, str) and _UUID.fullmatch(bad_id), (
        f"StartPipelineExecution returned a malformed execution id {bad_id!r}"
    )
    _, token = _pending_token(cp, pipeline, bad_id)
    _respond(cp, pipeline, token, "Rejected")
    bad_status = _finished(cp, pipeline, bad_id)
    assert bad_status == "Failed", f"the rejected execution ended {bad_status!r}, not 'Failed'"

    first = cp.rollback_stage(
        pipelineName=pipeline, stageName=_STAGE, targetPipelineExecutionId=good_id
    )["pipelineExecutionId"]
    assert isinstance(first, str) and _UUID.fullmatch(first), f"RollbackStage returned a malformed execution id {first!r}"
    assert first not in (good_id, bad_id), "the rollback reused an existing execution id"
    # The rollback re-runs the review action, so the stage stays busy until it is answered.
    _, rollback_token = _pending_token(cp, pipeline, first)

    got = _refusal(lambda: cp.rollback_stage(
        pipelineName=pipeline, stageName=_STAGE, targetPipelineExecutionId=good_id
    ))
    expected = (
        "UnableToRollbackStageException",
        f"Pipeline '{pipeline}' cannot start rollback since stage {_STAGE} is in progress.",
    )
    assert got == expected, f"a rollback during a running rollback gave {got!r}, expected {expected!r}"

    during = _until(
        lambda: _rollback_ids(cp, pipeline), lambda ids: first in ids,
        what="the first rollback appearing in ListPipelineExecutions",
    )
    assert during == {first}, (
        f"the refused rollback changed the rollback executions: {len(during)} listed, expected only the first"
    )

    _respond(cp, pipeline, rollback_token, "Approved")
    first_status = _finished(cp, pipeline, first)
    assert first_status == "Succeeded", f"the first rollback ended {first_status!r}, not 'Succeeded'"
    detail = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=first)["pipelineExecution"]
    assert detail.get("executionType") == "ROLLBACK", (
        f"the rollback execution reports executionType {detail.get('executionType')!r}, not 'ROLLBACK'"
    )
    target = (detail.get("rollbackMetadata") or {}).get("rollbackTargetPipelineExecutionId")
    assert target == good_id, "the rollback execution does not name the approved execution as its target"

    again = cp.rollback_stage(
        pipelineName=pipeline, stageName=_STAGE, targetPipelineExecutionId=good_id
    )["pipelineExecutionId"]
    assert isinstance(again, str) and _UUID.fullmatch(again), (
        f"the repeated RollbackStage returned a malformed execution id {again!r}"
    )
    assert again not in (good_id, bad_id, first), "the repeated rollback reused an existing execution id"
    after = _until(
        lambda: _rollback_ids(cp, pipeline), lambda ids: again in ids,
        what="the accepted rollback appearing in ListPipelineExecutions",
    )
    assert after == {first, again}, (
        f"{len(after)} rollback executions listed after the accepted retry, expected exactly 2"
    )
    _, token = _pending_token(cp, pipeline, again)
    _respond(cp, pipeline, token, "Approved")
    again_status = _finished(cp, pipeline, again)
    assert again_status == "Succeeded", f"the repeated rollback ended {again_status!r}, not 'Succeeded'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
