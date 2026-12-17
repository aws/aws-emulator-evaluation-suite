"""retry-stage-superseded-run-rejected-while-later-run-in-stage."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-stage-superseded-run-rejected-while-later-run-in-stage"
GROUP = "stage-retry"
SERVICES = ["codepipeline"]


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success fails the check, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _unless_missing(undo, *codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, budget_s=240.0):
    """Read until ``done`` holds; reads first, then backs off from 2 s; raises on timeout."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 30.0, 5.0))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.4, 6.0)


def _own_bucket(ctx, s3, versioned):
    bucket = ctx.unique_name("sim2real-cpl-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_delete():
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                          for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
                if doomed:
                    left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                    if left:
                        raise AssertionError(f"{len(left)} object(s) not deleted: {left[:2]!r}")
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _own_role(ctx, iam, service, statements):
    role = ctx.unique_name("sim2real-cpl-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scoped",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_unless_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="scoped"), "NoSuchEntity"))
    return arn


def _bucket_access(*buckets):
    return {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning",
                                          "s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{b}" for b in buckets] + [f"arn:aws:s3:::{b}/*" for b in buckets]}


def _put_source(s3, bucket, key):
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("release.txt", "release candidate\n")
    s3.put_object(Bucket=bucket, Key=key, Body=blob.getvalue())


def _source_stage(bucket, key):
    return {"name": "Source", "actions": [{
        "name": "Fetch", "outputArtifacts": [{"name": "Src"}],
        "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
        "configuration": {"S3Bucket": bucket, "S3ObjectKey": key, "PollForSourceChanges": "false"}}]}


def _approval(name):
    return {"name": name, "runOrder": 1,
            "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"}}


def _create_pipeline(ctx, cp, declaration):
    """CreatePipeline, waiting out only the refusal a just-created role's propagation causes."""
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err.get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(2 + 2 * attempt)
    name = declaration["name"]
    ctx.on_cleanup(_unless_missing(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException"))


def _run_status(cp, pipeline, run_id):
    """A run's status; None while the run is not yet readable after its start."""
    try:
        return cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id)[
            "pipelineExecution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineExecutionNotFoundException":
            return None
        raise


_RUN_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ENDED = ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled")


def _start(ctx, cp, pipeline, variables=None):
    kwargs = {"name": pipeline}
    if variables:
        kwargs["variables"] = [{"name": k, "value": v} for k, v in variables.items()]
    run_id = cp.start_pipeline_execution(**kwargs)["pipelineExecutionId"]
    assert _RUN_ID.fullmatch(run_id), f"StartPipelineExecution should answer a uuid run id, got {run_id!r}"

    def stop_if_running():
        if _run_status(cp, pipeline, run_id) in ("InProgress", None):
            try:
                cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id, abandon=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                         "PipelineExecutionNotFoundException"):
                    raise
        if _run_status(cp, pipeline, run_id) == "Stopping":
            _until(ctx, lambda: _run_status(cp, pipeline, run_id), lambda s: s != "Stopping",
                   "run stopped", budget_s=45.0)

    ctx.on_cleanup(stop_if_running)
    return run_id


def _ended(ctx, cp, pipeline, run_id):
    return _until(ctx, lambda: _run_status(cp, pipeline, run_id), lambda s: s in _ENDED,
                  f"run {run_id} ended")


def _stage(cp, pipeline, stage):
    for st in cp.get_pipeline_state(name=pipeline)["stageStates"]:
        if st["stageName"] == stage:
            return st
    raise AssertionError(f"stage {stage!r} missing from the pipeline state")


def _approval_token(st, action, run_id):
    """The pending approval's token in stage state ``st`` once ``run_id`` holds it, else None."""
    if st.get("latestExecution", {}).get("pipelineExecutionId") != run_id:
        return None
    for a in st.get("actionStates", []):
        latest = a.get("latestExecution", {})
        if a["actionName"] == action and latest.get("status") == "InProgress" and latest.get("token"):
            return latest["token"]
    return None


def _decide(ctx, cp, pipeline, stage, action, run_id, verdict):
    token = _approval_token(_until(ctx, lambda: _stage(cp, pipeline, stage),
                                   lambda st: bool(_approval_token(st, action, run_id)),
                                   f"{action} awaiting a decision in run {run_id}"), action, run_id)
    cp.put_approval_result(pipelineName=pipeline, stageName=stage, actionName=action, token=token,
                           result={"summary": f"{verdict} by the check", "status": verdict})


def _action_runs(cp, pipeline, run_id, action):
    """The run's executions of ``action``; empty while the run is not yet readable after its start."""
    found = []
    try:
        for page in cp.get_paginator("list_action_executions").paginate(
                pipelineName=pipeline, filter={"pipelineExecutionId": run_id}):
            found += [d for d in page["actionExecutionDetails"] if d["actionName"] == action]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PipelineExecutionNotFoundException":
            raise
    return found


_DECLINE = """
import boto3

_pipeline = boto3.client("codepipeline")


def handler(event, context):
    job = event["CodePipeline.job"]
    _pipeline.put_job_failure_result(
        jobId=job["id"], failureDetails={"type": "JobFailed", "message": "declined by the function"})
"""


def _declining_function(ctx, iam, lam):
    """A function that reports every job it is handed as failed; its role may write no logs."""
    role = _own_role(ctx, iam, "lambda.amazonaws.com", [{
        "Effect": "Allow", "Action": "codepipeline:PutJobFailureResult", "Resource": "*"}])
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as zf:
        zf.writestr("index.py", _DECLINE)
    name = ctx.unique_name("sim2real-cpl-")
    for attempt in range(10):
        try:
            arn = lam.create_function(FunctionName=name, Runtime="python3.12", Role=role, Handler="index.handler",
                                      Code={"ZipFile": code.getvalue()}, Timeout=30,
                                      Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2 + 2 * attempt)
    ctx.on_cleanup(_unless_missing(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _retire_creation_run(ctx, cp, pipeline):
    """Stop the run CreatePipeline starts by itself, so the check's own runs own every stage."""
    runs = _until(ctx, lambda: cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"],
                  bool, "the run a new pipeline starts")
    for summary in runs:
        if summary["status"] == "InProgress":
            cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=summary["pipelineExecutionId"],
                                       abandon=True)
        _ended(ctx, cp, pipeline, summary["pipelineExecutionId"])


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RetryStageExecution of a failed run is refused with StageNotRetryableException once a later run
    holds that stage, and nothing reruns for it; the later run's own failure is retried and reruns."""
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    store = _own_bucket(ctx, s3, versioned=False)
    source = _own_bucket(ctx, s3, versioned=True)
    _put_source(s3, source, "candidate.zip")
    fn, fn_arn = _declining_function(ctx, iam, ctx.client("lambda"))
    role = _own_role(ctx, iam, "codepipeline.amazonaws.com", [
        _bucket_access(store, source),
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"}])

    name = ctx.unique_name("sim2real-cpl-")
    _create_pipeline(ctx, cp, {
        "name": name, "roleArn": role, "pipelineType": "V2", "executionMode": "SUPERSEDED",
        "artifactStore": {"type": "S3", "location": store},
        "stages": [
            _source_stage(source, "candidate.zip"),
            {"name": "Work", "actions": [
                {"name": "Decline", "runOrder": 1, "configuration": {"FunctionName": fn},
                 "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"}},
                _approval("Hold")]},
        ],
    })
    _retire_creation_run(ctx, cp, name)

    def declines(run_id, count):
        return _until(ctx, lambda: [d["status"] for d in _action_runs(cp, name, run_id, "Decline")],
                      lambda s: s.count("Failed") >= count, f"{count} failed Decline run(s) in {run_id}")

    def retry(run_id):
        return cp.retry_stage_execution(pipelineName=name, stageName="Work", pipelineExecutionId=run_id,
                                        retryMode="FAILED_ACTIONS")

    earlier = _start(ctx, cp, name)
    declines(earlier, 1)
    _decide(ctx, cp, name, "Work", "Hold", earlier, "Rejected")
    status = _ended(ctx, cp, name, earlier)
    assert status == "Failed", f"the earlier run should fail in Work, got {status!r}"

    later = _start(ctx, cp, name)
    assert later != earlier, "each StartPipelineExecution should answer a new run id"
    declines(later, 1)
    _until(ctx, lambda: _stage(cp, name, "Work"), lambda st: bool(_approval_token(st, "Hold", later)),
           "the later run holding Work")

    got = _refusal(lambda: retry(earlier))
    assert got == (
        "StageNotRetryableException",
        f"The stage named Work in the {name} pipeline can't be retried now. Either it contains no failed "
        f"actions, the execution '{earlier}' is already superseded, or the pipeline definition has changed "
        "since the action(s) failed.",
    ), f"unexpected answer to retrying a run another run has superseded: {got!r}"
    holder = _stage(cp, name, "Work")["latestExecution"]["pipelineExecutionId"]
    assert holder == later, "the refused retry must leave the later run holding Work"
    reran = [d["status"] for d in _action_runs(cp, name, earlier, "Decline")]
    assert reran == ["Failed"], f"nothing may rerun for the refused run, its Decline runs are {reran!r}"

    _decide(ctx, cp, name, "Work", "Hold", later, "Rejected")
    status = _ended(ctx, cp, name, later)
    assert status == "Failed", f"the later run should fail in Work, got {status!r}"
    retried = retry(later)["pipelineExecutionId"]
    assert retried == later, "retrying the stage's own latest run should answer that run's id"
    declines(later, 2)
    _decide(ctx, cp, name, "Work", "Hold", later, "Rejected")
    status = _ended(ctx, cp, name, later)
    assert status == "Failed", f"the retried run should fail in Work again, got {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
