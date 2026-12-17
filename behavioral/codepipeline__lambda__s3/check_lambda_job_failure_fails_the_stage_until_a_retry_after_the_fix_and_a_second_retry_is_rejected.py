"""lambda-job-failure-fails-the-stage-until-a-retry-after-the-fix-and-a-second-retry-is-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-job-failure-fails-the-stage-until-a-retry-after-the-fix-and-a-second-retry-is-rejected"
GROUP = "cross-service"
SERVICES = ["codepipeline", "lambda", "s3"]

_WORKER = '''
import json, time
import boto3
from botocore.exceptions import ClientError

pipeline = boto3.client("codepipeline")
objects = boto3.client("s3")


def _settle(call, **kw):
    for attempt in range(8):
        try:
            return call(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(3)


def handler(event, context):
    job = event["CodePipeline.job"]
    gate = json.loads(job["data"]["actionConfiguration"]["configuration"]["UserParameters"])
    try:
        body = objects.get_object(Bucket=gate["bucket"], Key=gate["key"])["Body"].read().decode()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        _settle(pipeline.put_job_failure_result, jobId=job["id"], failureDetails={
            "type": "JobFailed", "message": f"gate object {gate['key']} unreadable: {code}"})
        return
    _settle(pipeline.put_job_success_result, jobId=job["id"], outputVariables={"gate": body})
'''

_RUNNING = ("InProgress", "Stopping")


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


def _zip_of(name: str, body: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, body)
    return buf.getvalue()


def _bucket(ctx, s3, prefix: str, versioned: bool) -> str:
    name = ctx.unique_name(prefix).lower()
    kw = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kw)
    ctx.on_cleanup(_teardown(lambda b=name: _drain_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _drain_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, prefix: str, principal: str, statements: list) -> str:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grant"),
                             "NoSuchEntity"))
    return arn


def _retry_on(codes: tuple, call):
    """Retry a create that a freshly made role makes fail until IAM has propagated it."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _stop_and_delete(cp, name: str) -> None:
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for ex in page["pipelineExecutionSummaries"]:
            if ex["status"] == "InProgress":
                try:
                    cp.stop_pipeline_execution(pipelineName=name,
                                               pipelineExecutionId=ex["pipelineExecutionId"],
                                               abandon=True)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                             "DuplicatedStopRequestException"):
                        raise
    cp.delete_pipeline(name=name)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _gate_state(cp, name: str) -> dict:
    stages = cp.get_pipeline_state(name=name)["stageStates"]
    gate = [s for s in stages if s["stageName"] == "Gate"]
    assert len(gate) == 1, f"pipeline state lists stages {[s['stageName'] for s in stages]!r}"
    return gate[0]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Lambda invoke action's PutJobFailureResult fails its stage with the function's message;
    after the cause is fixed, a FAILED_ACTIONS retry re-invokes it on the same execution, and a
    retry of the now-succeeded stage is refused with StageNotRetryableException.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_RetryStageExecution.html
    """
    s3, iam = ctx.client("s3"), ctx.client("iam")
    lam, cp = ctx.client("lambda"), ctx.client("codepipeline")
    left = ctx.time_left()
    leg = 150.0 if left is None else max(30.0, min(150.0, (left - 60.0) / 2))

    source = _bucket(ctx, s3, "sim2real-xsvc-cpsrc-", versioned=True)
    store = _bucket(ctx, s3, "sim2real-xsvc-cpart-", versioned=False)
    gates = _bucket(ctx, s3, "sim2real-xsvc-cpgate-", versioned=False)
    gate_key = "release/approved.txt"
    token = ctx.unique_name("go")
    s3.put_object(Bucket=source, Key="in.zip", Body=_zip_of("note.txt", b"release candidate"))

    worker_role = _role(ctx, iam, "sim2real-xsvc-cpl-fn-", "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["codepipeline:PutJobSuccessResult",
                                       "codepipeline:PutJobFailureResult"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{gates}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{gates}"}])
    fn = ctx.unique_name("sim2real-xsvc-cpl-")[:64]
    fn_arn = _retry_on(("InvalidParameterValueException",), lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=worker_role, Handler="index.handler",
        Code={"ZipFile": _zip_of("index.py", _WORKER.encode())}, Timeout=60,
        Tags={"sim2real": CHECK}))["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[\w-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
                        rf"{re.escape(fn)}", fn_arn), f"function ARN has an unexpected form: {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipeline_role = _role(ctx, iam, "sim2real-xsvc-cpl-pl-", "codepipeline.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation",
                                       "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{b}" for b in (source, store)]
         + [f"arn:aws:s3:::{b}/*" for b in (source, store)]},
        {"Effect": "Allow", "Action": ["lambda:InvokeFunction"], "Resource": fn_arn},
        {"Effect": "Allow", "Action": ["lambda:ListFunctions"], "Resource": "*"}])

    name = ctx.unique_name("sim2real-xsvc-cpl-")[:100]
    declaration = {
        "name": name, "roleArn": pipeline_role,
        "artifactStore": {"type": "S3", "location": store},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": source, "S3ObjectKey": "in.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Candidate"}]}]},
            {"name": "Gate", "actions": [{
                "name": "CheckGate", "runOrder": 1,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda",
                                 "version": "1"},
                "configuration": {"FunctionName": fn,
                                  "UserParameters": json.dumps({"bucket": gates, "key": gate_key})},
                "inputArtifacts": [{"name": "Candidate"}]}]},
        ],
    }
    _retry_on(("InvalidStructureException",), lambda: cp.create_pipeline(
        pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}]))
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(cp, name), "PipelineNotFoundException"))

    listed = _poll(lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
                   lambda xs: len(xs) >= 1, 60.0, "the pipeline's first execution")
    execution_id = listed[-1]["pipelineExecutionId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        execution_id), f"execution id has an unexpected form: {execution_id!r}"

    def _status() -> str:
        return cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=execution_id)[
            "pipelineExecution"]["status"]

    # The gate object does not exist yet, so the function reports the job failed.
    first = _poll(_status, lambda s: s not in _RUNNING, leg, "the first terminal status")
    assert first == "Failed", f"with no gate object the execution ended {first!r}, expected Failed"
    failed_message = f"gate object {gate_key} unreadable: NoSuchKey"
    action = _gate_state(cp, name)["actionStates"][0]
    latest = action.get("latestExecution", {})
    assert latest.get("status") == "Failed", f"CheckGate latest execution {latest!r}"
    assert latest.get("errorDetails", {}).get("message") == failed_message, (
        f"CheckGate error details {latest.get('errorDetails')!r}, expected message {failed_message!r}")

    # Fix the cause, then retry only the failed action on the same pipeline execution.
    s3.put_object(Bucket=gates, Key=gate_key, Body=token.encode())
    retried = _retry_on(("StageNotRetryableException",), lambda: cp.retry_stage_execution(
        pipelineName=name, stageName="Gate", pipelineExecutionId=execution_id,
        retryMode="FAILED_ACTIONS"))
    assert retried["pipelineExecutionId"] == execution_id, (
        f"retry answered execution {retried['pipelineExecutionId']!r}, not the failed one")

    def _gate_runs() -> list:
        runs = cp.list_action_executions(
            pipelineName=name, filter={"pipelineExecutionId": execution_id})["actionExecutionDetails"]
        return sorted((d for d in runs if d["actionName"] == "CheckGate"),
                      key=lambda d: d["startTime"])

    # The execution still reads Failed until the retried action is recorded, so wait for the
    # second CheckGate run to finish, then for the execution's status to follow it.
    gate_runs = _poll(_gate_runs, lambda rs: len(rs) >= 2 and rs[-1]["status"] != "InProgress",
                      leg, "a finished second CheckGate run")
    _poll(_status, lambda s: s == "Succeeded", 60.0, "the retried execution succeeding")
    assert [d["status"] for d in gate_runs] == ["Failed", "Succeeded"], (
        f"CheckGate ran {[d['status'] for d in gate_runs]!r}, expected one failure then one success")
    variables = gate_runs[1]["output"].get("outputVariables", {})
    assert variables == {"gate": token}, (
        f"retried run's output variables {variables!r}, expected the gate object's contents")

    # The stage now holds no failed action, so a further retry is refused.
    code, message = _refusal(lambda: cp.retry_stage_execution(
        pipelineName=name, stageName="Gate", pipelineExecutionId=execution_id,
        retryMode="FAILED_ACTIONS"))
    expected = (f"The stage named Gate in the {name} pipeline can't be retried now. Either it "
                f"contains no failed actions, the execution '{execution_id}' is already superseded, "
                "or the pipeline definition has changed since the action(s) failed.")
    assert (code, message) == ("StageNotRetryableException", expected), (
        f"retrying a succeeded stage gave {(code, message)!r}")
    count = len(_gate_runs())
    assert count == 2, f"the refused retry left {count} CheckGate runs, expected 2"
    assert _status() == "Succeeded", "the refused retry changed the execution's status"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
