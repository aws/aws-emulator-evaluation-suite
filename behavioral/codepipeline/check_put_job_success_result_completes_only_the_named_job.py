"""put-job-success-result-completes-only-the-named-job."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-job-success-result-completes-only-the-named-job"
GROUP = "job-results"
SERVICES = ["codepipeline"]

_TAG = {"Key": "sim2real", "Value": "put-job-success-result-completes-only-the-named-job"}

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# The worker records its job id in the check's bucket and leaves the job open for the check.
_WORKER = '''
import json
import time
import boto3

s3 = boto3.client("s3")


def handler(event, context):
    job = event["CodePipeline.job"]
    params = json.loads(job["data"]["actionConfiguration"]["configuration"]["UserParameters"])
    for attempt in range(8):
        try:
            s3.put_object(Bucket=params["bucket"], Key=params["key"], Body=job["id"].encode())
            return
        except Exception:
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
'''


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


def _poll(read, what: str, budget_s: float):
    """Return the first truthy ``read()``, backing off from 1 s; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)


def _make_role(iam, name: str, principal: str, policy: dict) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(iam, name: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    def purge() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)

    _teardown(purge, "NoSuchBucket")()


def _retire_pipeline(cp, name: str) -> None:
    """Abandon any running execution, wait for it to settle, then delete the pipeline."""
    try:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for run in runs:
        if run["status"] == "InProgress":
            _teardown(lambda rid=run["pipelineExecutionId"]: cp.stop_pipeline_execution(
                pipelineName=name, pipelineExecutionId=rid, abandon=True, reason="check teardown"),
                "PipelineExecutionNotStoppableException", "DuplicatedStopRequestException")()

    def settled():
        live = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
        return not any(r["status"] in ("InProgress", "Stopping") for r in live)

    _poll(settled, "the abandoned executions stopping", 240)
    cp.delete_pipeline(name=name)


def _past_source(cp, pipeline: str, budget_s: float = 300) -> str:
    """Execution id of the first run once its Source stage succeeds; a failed source read (a
    just-made role not yet usable) is retried until the deadline, which raises."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        source = cp.get_pipeline_state(name=pipeline)["stageStates"][0].get("latestExecution", {})
        if source.get("status") == "Succeeded":
            execution = source["pipelineExecutionId"]
            assert _UUID.fullmatch(execution), f"the execution id is not a UUID ({len(execution)} chars)"
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"the first execution's Source stage did not succeed within {budget_s:.0f}s")
        if source.get("status") == "Failed":
            cp.retry_stage_execution(pipelineName=pipeline, stageName="Source",
                                     pipelineExecutionId=source["pipelineExecutionId"], retryMode="FAILED_ACTIONS")
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)

def _source_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload.txt", "pipeline input\n")
    return buf.getvalue()


def _create_with_role_retry(create, budget_s: float = 90):
    """Retry a create only while a just-made role is not yet usable by the service."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidParameterValueException", "InvalidStructureException"):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 12.0)
    raise AssertionError("the service never accepted the freshly created role")


def _latest_by_action(cp, pipeline: str, run_id: str) -> dict:
    details = []
    for page in cp.get_paginator("list_action_executions").paginate(
            pipelineName=pipeline, filter={"pipelineExecutionId": run_id}):
        details.extend(page["actionExecutionDetails"])
    latest: dict = {}
    for d in sorted(details, key=lambda d: d["startTime"]):
        latest[d["actionName"]] = d
    return latest


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutJobSuccessResult completes exactly the job its jobId names: of two parallel Lambda jobs,
    the reported one succeeds with its own output variables while its sibling stays in progress.
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    bucket = ctx.unique_name("sim2real-cpjob-")[:63].lower()
    pipeline = ctx.unique_name("sim2real-cpjob-")
    function = ctx.unique_name("sim2real-cpjob-")[:64]
    cp_role = ctx.unique_name("sim2real-cpjob-p-")[:64]
    fn_role = ctx.unique_name("sim2real-cpjob-f-")[:64]
    bucket_arn = f"arn:aws:s3:::{bucket}"
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{function}"

    ctx.on_cleanup(lambda: _drop_role(iam, cp_role))
    cp_role_arn = _make_role(iam, cp_role, "codepipeline.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                           "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"],
             "Resource": [bucket_arn, f"{bucket_arn}/*"]},
            {"Effect": "Allow", "Action": ["lambda:InvokeFunction"], "Resource": fn_arn},
            {"Effect": "Allow", "Action": ["lambda:ListFunctions"], "Resource": "*"},
        ],
    })
    ctx.on_cleanup(lambda: _drop_role(iam, fn_role))
    fn_role_arn = _make_role(iam, fn_role, "lambda.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"{bucket_arn}/jobs/*"}],
    })

    # S3 takes no LocationConstraint for its us-east-1 home Region.
    create_args = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **create_args)
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="source/input.zip", Body=_source_zip())

    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as zf:
        zf.writestr("worker.py", _WORKER)
    _create_with_role_retry(lambda: lam.create_function(
        FunctionName=function, Runtime="python3.13", Role=fn_role_arn, Handler="worker.handler",
        Code={"ZipFile": code.getvalue()}, Timeout=60, MemorySize=128, Tags={_TAG["Key"]: _TAG["Value"]}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def invoke(action: str) -> dict:
        return {
            "name": action,
            "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
            "configuration": {"FunctionName": function,
                              "UserParameters": json.dumps({"bucket": bucket, "key": f"jobs/{action}"})},
            "runOrder": 1,
        }

    declaration = {
        "name": pipeline,
        "roleArn": cp_role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "pipelineType": "V2",
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "source/input.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Fetched"}],
                "runOrder": 1,
            }]},
            {"name": "Work", "actions": [invoke("Alpha"), invoke("Beta")]},
        ],
    }
    _create_with_role_retry(lambda: cp.create_pipeline(pipeline=declaration, tags=[{"key": _TAG["Key"], "value": _TAG["Value"]}]))
    ctx.on_cleanup(lambda: _retire_pipeline(cp, pipeline))
    run_id = _past_source(cp, pipeline)

    def job_id(action: str):
        try:
            return s3.get_object(Bucket=bucket, Key=f"jobs/{action}")["Body"].read().decode()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchKey":
                return None
            raise

    alpha_job = _poll(lambda: job_id("Alpha"), "the Alpha Lambda job being handed to its worker", 400)
    beta_job = _poll(lambda: job_id("Beta"), "the Beta Lambda job being handed to its worker", 120)
    for action, handed in (("Alpha", alpha_job), ("Beta", beta_job)):
        assert _UUID.fullmatch(handed), f"the {action} worker was handed a job id that is not a UUID ({len(handed)} chars)"
    assert alpha_job != beta_job, "two parallel actions were handed the same job id"

    cp.put_job_success_result(
        jobId=alpha_job,
        outputVariables={"lane": "alpha", "score": "7"},
    )

    def alpha_done():
        latest = _latest_by_action(cp, pipeline, run_id)
        return latest if latest.get("Alpha", {}).get("status") == "Succeeded" else None

    latest = _poll(alpha_done, "the Alpha action reaching Succeeded", 120)
    beta_status = latest["Beta"]["status"]
    assert beta_status == "InProgress", (
        f"reporting Alpha's job moved its unreported sibling Beta to {beta_status!r}, expected 'InProgress'")
    beta_state = next(a for a in cp.get_pipeline_state(name=pipeline)["stageStates"][1]["actionStates"]
                      if a["actionName"] == "Beta")
    assert beta_state["latestExecution"]["status"] == "InProgress", (
        f"GetPipelineState shows Beta as {beta_state['latestExecution']['status']!r} before its job was reported")

    cp.put_job_success_result(
        jobId=beta_job,
        outputVariables={"lane": "beta"},
    )

    def run_finished():
        status = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id)[
            "pipelineExecution"]["status"]
        return status if status in ("Succeeded", "Failed", "Stopped", "Superseded") else None

    final = _poll(run_finished, "the pipeline execution finishing", 180)
    assert final == "Succeeded", f"the execution ended {final!r} after both jobs reported success"

    latest = _latest_by_action(cp, pipeline, run_id)
    for action, variables in (("Alpha", {"lane": "alpha", "score": "7"}), ("Beta", {"lane": "beta"})):
        out = latest[action]["output"]
        assert latest[action]["status"] == "Succeeded", f"{action} ended {latest[action]['status']!r}"
        assert out["outputVariables"] == variables, (
            f"{action} carries output variables {out['outputVariables']!r}, expected its own {variables!r}")
        result = out["executionResult"]
        assert result["externalExecutionId"] == function, (
            f"{action} names external execution {result.get('externalExecutionId')!r}, not its function")

    for action_state in cp.get_pipeline_state(name=pipeline)["stageStates"][1]["actionStates"]:
        name = action_state["actionName"]
        shown = action_state["latestExecution"]
        assert shown["status"] == "Succeeded", f"GetPipelineState shows {name} as {shown['status']!r}"
        assert shown["actionExecutionId"] == latest[name]["actionExecutionId"], (
            f"GetPipelineState and ListActionExecutions disagree on which execution of {name} is latest")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
