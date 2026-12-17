"""stage-transition-pipeline-name-longer-than-100-characters-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "stage-transition-pipeline-name-longer-than-100-characters-rejected"
GROUP = "validation"
SERVICES = ["codepipeline"]

_TAG = [{"Key": "sim2real", "Value": "codepipeline-transition-name-bound"}]
_NAME_MAX = 100
_REASON = "held for release review"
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


def _wait_for(ctx, read, ready, what: str, wanted_s: float = 120.0):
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


def _unfinished(cp, pipeline: str) -> list:
    found = []
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline):
        found += [s for s in page.get("pipelineExecutionSummaries", [])
                  if s["status"] not in _DONE]
    return found


def _stop_all(cp, pipeline: str) -> None:
    """Abandon every unfinished execution, then wait until each one has stopped."""
    for summary in _unfinished(cp, pipeline):
        if summary["status"] != "Stopping":
            cp.stop_pipeline_execution(
                pipelineName=pipeline, pipelineExecutionId=summary["pipelineExecutionId"],
                abandon=True, reason="check cleanup")
    stop = time.monotonic() + 30
    while _unfinished(cp, pipeline):
        if time.monotonic() > stop:
            raise AssertionError(f"executions of {pipeline} still running after 30 s")
        time.sleep(2)


def _signoff(cp, pipeline: str) -> dict:
    for stage in cp.get_pipeline_state(name=pipeline).get("stageStates", []):
        if stage["stageName"] == "Hold":
            for action in stage.get("actionStates", []):
                if action["actionName"] == "Signoff":
                    return action.get("latestExecution", {})
    return {}


def _inbound(cp, pipeline: str) -> dict:
    for stage in cp.get_pipeline_state(name=pipeline).get("stageStates", []):
        if stage["stageName"] == "Hold":
            return stage.get("inboundTransitionState", {})
    return {}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Stage transitions toggle on a pipeline whose name is exactly 100 characters, while a
    101-character name is refused with ValidationException and leaves that pipeline untouched.
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-cpname-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("notes.txt", "transition name bound\n")
    s3.put_object(Bucket=bucket, Key="input/notes.zip", Body=archive.getvalue())

    role = ctx.unique_name("sim2real-behav-cpname-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="store", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                       "s3:GetBucketVersioning", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="store"),
                             "NoSuchEntity"))

    stem = ctx.unique_name("sim2real-behav-cpname-")
    longest = (stem + "-" + "n" * _NAME_MAX)[:_NAME_MAX]
    one_over = longest + "n"
    assert len(longest) == _NAME_MAX and len(one_over) == _NAME_MAX + 1

    declaration = {
        "name": longest, "roleArn": role_arn, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "input/notes.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Notes"}]}]},
            {"name": "Hold", "actions": [{
                "name": "Signoff", "runOrder": 1,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"}}]},
        ],
    }
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration,
                               tags=[{"key": "sim2real", "value": "transition-name"}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=longest),
                             "PipelineNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _stop_all(cp, longest), "PipelineNotFoundException"))

    stored = cp.get_pipeline(name=longest)["pipeline"]["name"]
    assert stored == longest, f"the pipeline was stored as {stored!r} (length {len(stored)})"
    assert _inbound(cp, longest).get("enabled") is True, (
        f"a new pipeline's inbound transition is {_inbound(cp, longest)!r}")

    length_refusal = ("ValidationException",
                      "1 validation error detected: Value at 'pipelineName' failed to satisfy "
                      f"constraint: Member must have length less than or equal to {_NAME_MAX}")
    got = _refusal(lambda: cp.disable_stage_transition(
        pipelineName=one_over, stageName="Hold", transitionType="Inbound", reason=_REASON))
    assert got == length_refusal, f"disabling under a 101-character name was answered {got!r}"
    untouched = _inbound(cp, longest)
    assert untouched.get("enabled") is True, (
        f"the refused 101-character name changed the 100-character pipeline: {untouched!r}")

    cp.disable_stage_transition(pipelineName=longest, stageName="Hold",
                                transitionType="Inbound", reason=_REASON)
    held = _wait_for(ctx, lambda: _inbound(cp, longest), lambda t: t.get("enabled") is False,
                     "the inbound transition to read disabled")
    assert held.get("disabledReason") == _REASON, f"disabled transition reads {held!r}"

    got = _refusal(lambda: cp.enable_stage_transition(
        pipelineName=one_over, stageName="Hold", transitionType="Inbound"))
    assert got == length_refusal, f"enabling under a 101-character name was answered {got!r}"
    still = _inbound(cp, longest)
    assert still.get("enabled") is False and still.get("disabledReason") == _REASON, (
        f"the refused enable changed the 100-character pipeline: {still!r}")

    cp.enable_stage_transition(pipelineName=longest, stageName="Hold", transitionType="Inbound")
    reopened = _wait_for(ctx, lambda: _inbound(cp, longest), lambda t: t.get("enabled") is True,
                         "the inbound transition to read enabled again")
    assert "disabledReason" not in reopened, f"re-enabled transition still reads {reopened!r}"

    # With the transition open the first execution reaches Hold and finishes once signed off.
    pending = _wait_for(ctx, lambda: _signoff(cp, longest), lambda e: bool(e.get("token")),
                        "the execution to wait in the Hold stage", 240.0)
    token = pending["token"]
    assert isinstance(token, str) and _UUID.fullmatch(token), (
        f"the approval token is not a UUID: {type(token).__name__} of length {len(str(token))}")
    cp.put_approval_result(pipelineName=longest, stageName="Hold", actionName="Signoff",
                           token=token,
                           result={"summary": "released", "status": "Approved"})
    runs = _wait_for(ctx, lambda: cp.list_pipeline_executions(pipelineName=longest)
                     ["pipelineExecutionSummaries"],
                     lambda r: bool(r) and all(x["status"] in _DONE for x in r),
                     "the execution to finish", 240.0)
    assert [x["status"] for x in runs] == ["Succeeded"], (
        f"executions of the 100-character pipeline ended {[x['status'] for x in runs]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
