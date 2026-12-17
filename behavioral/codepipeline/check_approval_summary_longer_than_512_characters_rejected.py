"""approval-summary-longer-than-512-characters-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "approval-summary-longer-than-512-characters-rejected"
GROUP = "validation"
SERVICES = ["codepipeline"]

_TAG = [{"Key": "sim2real", "Value": "codepipeline-approval-summary-bound"}]
_SUMMARY_MAX = 512
_DONE = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _cap(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))


def _wait_for(ctx, read, ready, what: str, wanted_s: float = 240.0):
    """Re-read until ``ready`` holds; raises naming ``what`` and the last value on timeout."""
    stop = time.monotonic() + _cap(ctx, wanted_s)
    value = read()
    while not ready(value):
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _empty_versioned_bucket(s3, bucket: str) -> None:
    """Delete every version, then the bucket; a late artifact write earns a bounded retry."""
    for attempt in range(5):
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                errors = s3.delete_objects(Bucket=bucket,
                                           Delete={"Objects": doomed}).get("Errors")
                if errors:
                    raise RuntimeError(f"objects survived DeleteObjects in {bucket}: "
                                       f"{errors[:3]!r}")
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 4:
                raise
            time.sleep(2 ** attempt)


def _stop_if_running(cp, pipeline: str, execution_id: str) -> None:
    status = cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=execution_id)["pipelineExecution"]["status"]
    if status not in _DONE:
        cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=execution_id,
                                   abandon=True, reason="check cleanup")


def _create_pipeline(cp, declaration: dict, ctx):
    """CreatePipeline refuses a role it cannot yet assume; retry that one refusal, bounded."""
    for attempt in range(10):
        try:
            return cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real",
                                                                   "value": "approval"}])
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]:
                raise
            if attempt == 9 or (ctx.time_left() is not None and ctx.time_left() < 120):
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _review_state(cp, pipeline: str) -> dict:
    for stage in cp.get_pipeline_state(name=pipeline).get("stageStates", []):
        if stage["stageName"] == "Review":
            for action in stage.get("actionStates", []):
                if action["actionName"] == "Gate":
                    return action.get("latestExecution", {})
    return {}


def _review_records(cp, pipeline: str, execution_id: str) -> list:
    found, token = [], None
    while True:
        kw = {"pipelineName": pipeline, "filter": {"pipelineExecutionId": execution_id}}
        if token:
            kw["nextToken"] = token
        page = cp.list_action_executions(**kw)
        found += [d for d in page.get("actionExecutionDetails", [])
                  if d.get("stageName") == "Review" and d.get("actionName") == "Gate"]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pending manual approval refuses a 513-character summary with ValidationException and stays
    pending, then takes a 512-character one, resumes the execution and records that summary.
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-cpsum-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("release.txt", "approval summary bound\n")
    s3.put_object(Bucket=bucket, Key="input/release.zip", Body=archive.getvalue())

    role = ctx.unique_name("sim2real-behav-cpsum-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    store = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                   "s3:GetBucketVersioning", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="store", PolicyDocument=json.dumps(store))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="store"),
                             "NoSuchEntity"))

    pipeline = ctx.unique_name("sim2real-behav-cpsum-")
    declaration = {
        "name": pipeline, "roleArn": role_arn, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "input/release.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Release"}]}]},
            {"name": "Review", "actions": [{
                "name": "Gate", "runOrder": 1,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"}}]},
        ],
    }
    _create_pipeline(cp, declaration, ctx)
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline),
                             "PipelineNotFoundException"))

    # CreatePipeline starts the first execution itself.
    summaries = _wait_for(
        ctx, lambda: cp.list_pipeline_executions(pipelineName=pipeline)
        ["pipelineExecutionSummaries"], lambda s: len(s) >= 1, "the first execution")
    execution_id = summaries[-1]["pipelineExecutionId"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(cp, pipeline, execution_id),
                             "PipelineNotFoundException", "PipelineExecutionNotFoundException"))
    assert isinstance(execution_id, str) and _UUID.fullmatch(execution_id), (
        f"the execution id is not a UUID: length {len(str(execution_id))}")

    pending = _wait_for(ctx, lambda: _review_state(cp, pipeline), lambda e: bool(e.get("token")),
                        "the approval token of the Review stage")
    token = pending["token"]
    assert isinstance(token, str) and _UUID.fullmatch(token), (
        f"the approval token is not a UUID: {type(token).__name__} of length {len(str(token))}")
    assert pending.get("status") == "InProgress", f"approval not pending: {pending!r}"

    # Summaries derive from the token AWS minted for this execution.
    over = ((token + ":") * 20)[: _SUMMARY_MAX + 1]
    at_limit = ((token[::-1] + ";") * 20)[:_SUMMARY_MAX]
    assert len(over) == _SUMMARY_MAX + 1 and len(at_limit) == _SUMMARY_MAX

    got = _refusal(lambda: cp.put_approval_result(
        pipelineName=pipeline, stageName="Review", actionName="Gate", token=token,
        result={"summary": over, "status": "Approved"}))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'result.summary' failed to satisfy "
                   f"constraint: Member must have length less than or equal to {_SUMMARY_MAX}"), (
        f"a {_SUMMARY_MAX + 1}-character summary was refused as {got!r}")

    still = _review_state(cp, pipeline)
    assert still.get("status") == "InProgress" and still.get("token") == token, (
        f"the refused summary changed the pending approval: {still!r}")
    status = cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=execution_id)["pipelineExecution"]["status"]
    assert status == "InProgress", f"execution left InProgress after the refusal: {status!r}"

    approved = cp.put_approval_result(
        pipelineName=pipeline, stageName="Review", actionName="Gate", token=token,
        result={"summary": at_limit, "status": "Approved"})
    assert "approvedAt" in approved, f"PutApprovalResult answered without approvedAt: {approved!r}"

    final = _wait_for(
        ctx, lambda: cp.get_pipeline_execution(pipelineName=pipeline,
                                               pipelineExecutionId=execution_id)
        ["pipelineExecution"]["status"], lambda s: s in _DONE, "the execution to finish")
    assert final == "Succeeded", f"the approved execution ended {final!r}"

    records = _wait_for(ctx, lambda: _review_records(cp, pipeline, execution_id),
                        lambda r: any(d.get("status") == "Succeeded" for d in r),
                        "a Succeeded record of the approval action")
    assert len(records) == 1, f"expected one approval action record, got {records!r}"
    result = records[0].get("output", {}).get("executionResult", {})
    assert result.get("externalExecutionSummary") == at_limit, (
        f"the recorded approval summary is {result.get('externalExecutionSummary')!r} "
        f"(length {len(result.get('externalExecutionSummary') or '')}), "
        f"not the {_SUMMARY_MAX}-character summary that was accepted")

    shown = _review_state(cp, pipeline)
    assert shown.get("status") == "Succeeded" and shown.get("summary") == at_limit, (
        f"GetPipelineState shows the approval as {shown!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
