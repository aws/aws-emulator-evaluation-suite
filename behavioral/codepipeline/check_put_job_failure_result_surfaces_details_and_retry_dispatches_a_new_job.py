"""put-job-failure-result-surfaces-details-and-retry-dispatches-a-new-job."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-job-failure-result-surfaces-details-and-retry-dispatches-a-new-job"
GROUP = "job-results"
SERVICES = ["codepipeline"]

_SOURCE = "incoming/build.zip"
_MARK = "jobs-received/"
_STAGE = "Verify"
_ACTION = "Probe"

# The function only notes each job id it is handed; results are reported from outside it.
_HANDLER = """
import boto3

_s3 = boto3.client("s3")


def handler(event, context):
    job = event["CodePipeline.job"]
    bucket = job["data"]["actionConfiguration"]["configuration"]["UserParameters"]
    _s3.put_object(Bucket=bucket, Key="jobs-received/" + job["id"], Body=b"1")
    return {"noted": job["id"]}
"""


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it returned {got!r}")


def _tolerate_missing(undo, *codes: str):
    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return wrapped


def _zip_of(name: str, text: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return out.getvalue()


def _wipe_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            errs = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errs:
                raise AssertionError(f"{len(errs)} version(s) could not be deleted: {errs[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _reap_log_group(logs, name: str, reads: int = 3, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} came back for {budget_s}s")
            time.sleep(2)


def _service_role(ctx, iam, principal: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-cpjf-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate_missing(lambda r=name: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grants",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return arn


def _until_role_ready(fn, codes: tuple):
    """Retry ``fn`` a bounded number of times while a fresh role is still propagating."""
    wait = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 1.5, 10.0)
    raise AssertionError("unreachable")


def _deadline(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))


def _received(s3, bucket: str) -> set:
    found = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_MARK):
        found.update(o["Key"][len(_MARK):] for o in page.get("Contents", []))
    return found


def _await_jobs(ctx, s3, bucket: str, count: int) -> set:
    until = _deadline(ctx, 240.0)
    while True:
        jobs = _received(s3, bucket)
        if len(jobs) >= count:
            return jobs
        if time.monotonic() > until:
            raise AssertionError(f"wanted {count} job(s) at the function, it received {len(jobs)}")
        time.sleep(2)


def _await_end(ctx, cp, pipeline: str, exec_id: str) -> str:
    until = _deadline(ctx, 180.0)
    while True:
        status = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=exec_id)[
            "pipelineExecution"]["status"]
        if status in ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"):
            return status
        if time.monotonic() > until:
            raise AssertionError(f"the execution is still {status!r}")
        time.sleep(2)


def _probe_runs(ctx, cp, pipeline: str, exec_id: str, want: list) -> list:
    """The action's executions, re-read until their sorted statuses are ``want`` or time runs out."""
    until = _deadline(ctx, 90.0)
    while True:
        runs = []
        for page in cp.get_paginator("list_action_executions").paginate(
                pipelineName=pipeline, filter={"pipelineExecutionId": exec_id}):
            runs.extend(r for r in page["actionExecutionDetails"] if r["actionName"] == _ACTION)
        if sorted(r["status"] for r in runs) == want or time.monotonic() > until:
            return runs
        time.sleep(2)


def _action_state(ctx, cp, pipeline: str, want: str) -> dict:
    """The action's latest execution in the pipeline state, re-read until it shows ``want``."""
    until = _deadline(ctx, 90.0)
    while True:
        stages = {st["stageName"]: st for st in cp.get_pipeline_state(name=pipeline)["stageStates"]}
        latest = stages[_STAGE]["actionStates"][0].get("latestExecution", {})
        if latest.get("status") == want or time.monotonic() > until:
            return latest
        time.sleep(2)


def _stop_in_flight(cp, pipeline: str) -> None:
    try:
        runs = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for item in runs:
        if item["status"] in ("InProgress", "Stopping"):
            try:
                cp.stop_pipeline_execution(pipelineName=pipeline,
                                           pipelineExecutionId=item["pipelineExecutionId"],
                                           abandon=True, reason="teardown")
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                         "DuplicatedStopRequestException"):
                    raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A job failed through PutJobFailureResult fails its Lambda action with the reported message,
    naming the function as its external id; the job then refuses a success, and a stage retry
    dispatches a fresh job that completes the same execution.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cp = ctx.client("codepipeline")

    bucket = ctx.unique_name("sim2real-cpjf-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_tolerate_missing(lambda: _wipe_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=_SOURCE, Body=_zip_of("build.txt", "failure then retry\n"))

    fn_name = ctx.unique_name("sim2real-cpjf-fn-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    fn_role = _service_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/{_MARK}*"}])
    pipe_role = _service_role(ctx, iam, "codepipeline.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning", "s3:PutObject",
                    "s3:GetBucketLocation", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"}])

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _until_role_ready(lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Handler="index.handler", Role=fn_role,
        Code={"ZipFile": _zip_of("index.py", _HANDLER)}, Timeout=30, MemorySize=128,
        Tags={"sim2real": CHECK}), ("InvalidParameterValueException",))
    ctx.on_cleanup(_tolerate_missing(lambda: lam.delete_function(FunctionName=fn_name),
                                     "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipeline = ctx.unique_name("sim2real-cpjf-pipe-")[:100]
    decl = {
        "name": pipeline, "roleArn": pipe_role,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Take",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Build"}]}]},
            {"name": _STAGE, "actions": [{
                "name": _ACTION,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn_name, "UserParameters": bucket},
                "inputArtifacts": [{"name": "Build"}]}]},
        ],
    }
    _until_role_ready(lambda: cp.create_pipeline(pipeline=decl, tags=[{"key": "sim2real", "value": CHECK}]),
                      ("InvalidStructureException",))
    ctx.on_cleanup(_tolerate_missing(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _stop_in_flight(cp, pipeline))

    (first_job,) = _await_jobs(ctx, s3, bucket, 1)
    exec_id = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"][0][
        "pipelineExecutionId"]
    reason = f"probe rejected build of {pipeline}"
    external = f"ext-{first_job[:8]}"
    cp.put_job_failure_result(jobId=first_job, failureDetails={
        "type": "JobFailed", "message": reason, "externalExecutionId": external})

    status = _await_end(ctx, cp, pipeline, exec_id)
    assert status == "Failed", f"the execution ended {status!r} after the job was failed"
    latest = _action_state(ctx, cp, pipeline, "Failed")
    assert latest["status"] == "Failed", f"the {_ACTION} action state reads {latest['status']!r}"
    assert latest["errorDetails"]["message"] == reason, (
        f"the action's error message reads {latest['errorDetails']['message']!r}, reported {reason!r}")
    # For a Lambda invoke action the state names the function, not the reported external id.
    assert latest["externalExecutionId"] == fn_name, (
        f"the action's external id reads {latest['externalExecutionId']!r}, expected the function name")

    runs = _probe_runs(ctx, cp, pipeline, exec_id, ["Failed"])
    assert [r["status"] for r in runs] == ["Failed"], f"action executions were {[r['status'] for r in runs]!r}"
    result = runs[0]["output"]["executionResult"]
    assert result["externalExecutionId"] == fn_name, "executionResult does not name the function"
    assert result["errorDetails"] == {"code": "JobFailed"}, (
        f"executionResult errorDetails were {result['errorDetails']!r}, the job failed as JobFailed")
    assert result["externalExecutionSummary"] == reason, (
        f"executionResult summary was {result['externalExecutionSummary']!r}, reported {reason!r}")

    late = _rejection(lambda: cp.put_job_success_result(jobId=first_job))
    assert late[0] == "InvalidJobStateException", f"succeeding the failed job gave {late!r}"
    # The message names the job id between these; only the frame is graded.
    assert late[1].startswith("Job with id ") and late[1].endswith(" has already terminated"), (
        f"the refusal should say the job has already terminated, it read {late[1]!r}")

    cp.retry_stage_execution(pipelineName=pipeline, stageName=_STAGE, pipelineExecutionId=exec_id,
                             retryMode="FAILED_ACTIONS")
    jobs = _await_jobs(ctx, s3, bucket, 2)
    fresh = jobs - {first_job}
    assert len(fresh) == 1, f"the retry should dispatch exactly one new job, saw {len(fresh)}"
    cp.put_job_success_result(jobId=fresh.pop())

    status = _await_end(ctx, cp, pipeline, exec_id)
    assert status == "Succeeded", f"the retried execution ended {status!r}"
    statuses = sorted(r["status"] for r in _probe_runs(ctx, cp, pipeline, exec_id, ["Failed", "Succeeded"]))
    assert statuses == ["Failed", "Succeeded"], f"action executions after the retry were {statuses!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
