"""lambda-job-failure-reaches-the-action-and-cannot-be-reversed-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-job-failure-reaches-the-action-and-cannot-be-reversed-rejected"
GROUP = "job-results"
SERVICES = ["codepipeline", "lambda"]

_KEY = "feed/input.zip"

# The function reports its own job: success echoes UserParameters as an output variable, a
# "fail:" prefix reports a failure whose message carries the job id and the input bucket.
_HANDLER = '''
import json
import time

import boto3

cp = boto3.client("codepipeline")


def _report(fn, **kw):
    for attempt in range(8):
        try:
            return fn(**kw)
        except cp.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))


def handler(event, context):
    job = event["CodePipeline.job"]
    data = job["data"]
    params = data["actionConfiguration"]["configuration"].get("UserParameters", "")
    bucket = data["inputArtifacts"][0]["location"]["s3Location"]["bucketName"]
    if params.startswith("fail:"):
        note = json.dumps({"note": params[5:], "job": job["id"], "bucket": bucket})
        _report(cp.put_job_failure_result, jobId=job["id"],
                failureDetails={"type": "JobFailed", "message": note})
    else:
        _report(cp.put_job_success_result, jobId=job["id"],
                outputVariables={"echo": params, "bucket": bucket})
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` meets; raises when ``fn`` succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


def _zip(name: str, body: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, body)
    return out.getvalue()


def _drain_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        gone = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if gone:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": gone, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, prefix: str, service: str, statements: list) -> str:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _function(ctx, lam, logs, role_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-cpjob-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip("index.py", _HANDLER)}, Timeout=60, MemorySize=128,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _retire(cp, pipeline: str) -> None:
    """Abandon running executions, wait until none runs, then delete the pipeline."""
    def running():
        return [e["pipelineExecutionId"]
                for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline)
                for e in page["pipelineExecutionSummaries"] if e["status"] in ("InProgress", "Stopping")]

    for exec_id in running():
        try:
            cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=exec_id,
                                       abandon=True, reason="cleanup")
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                     "DuplicatedStopRequestException"):
                raise
    limit = time.monotonic() + 40
    while running():
        if time.monotonic() > limit:
            raise AssertionError(f"{pipeline} kept running executions 40 s after the stop")
        time.sleep(2)
    cp.delete_pipeline(name=pipeline)


def _invoke(name: str, function: str, params: str) -> dict:
    return {"name": name, "runOrder": 1,
            "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
            "configuration": {"FunctionName": function, "UserParameters": params},
            "inputArtifacts": [{"name": "Feed"}]}


def _finished(cp, pipeline: str, budget_s: float) -> dict:
    """The pipeline's execution once it leaves InProgress."""
    deadline = time.monotonic() + budget_s
    while True:
        runs = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]
        if runs and runs[0]["status"] not in ("InProgress", "Stopping"):
            return runs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no finished execution of {pipeline} within {budget_s:.0f} s: "
                                 f"{[r['status'] for r in runs]!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Lambda invoke action receives its UserParameters and input bucket; the function's reported
    failure message and output variables reach the actions, and its failed job refuses a success.
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/actions-invoke-lambda-function.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cp = ctx.client("codepipeline")

    bucket = ctx.unique_name("sim2real-xsvc-cpjob-")[:63].lower()
    make = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        make["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**make)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_zip("data.txt", "payload\n"))

    pipeline_role = _role(ctx, iam, "sim2real-xsvc-cpjobsvc-", "codepipeline.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["lambda:InvokeFunction", "lambda:ListFunctions"], "Resource": "*"}])
    function_role = _role(ctx, iam, "sim2real-xsvc-cpjobfn-", "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["codepipeline:PutJobSuccessResult",
                                       "codepipeline:PutJobFailureResult"], "Resource": "*"}])
    function, _ = _function(ctx, lam, logs, function_role)

    nonce = ctx.unique_name("n")[-12:]
    passing = f"pass-{nonce}"
    failing_note = f"halted-{nonce}"
    pipeline = ctx.unique_name("sim2real-xsvc-cpjob-")[:100]
    declaration = {
        "name": pipeline, "roleArn": pipeline_role,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Ingest", "actions": [{
                "name": "Read",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Feed"}]}]},
            {"name": "Work", "actions": [_invoke("Echo", function, passing),
                                         _invoke("Trip", function, f"fail:{failing_note}")]},
        ],
    }
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            # The pipeline role is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _retire(cp, pipeline), "PipelineNotFoundException"))

    done = _finished(cp, pipeline, min(420.0, (ctx.time_left() or 900.0) - 90))
    assert done["status"] == "Failed", f"the execution with a failing job ended {done['status']!r}"

    actions = {a["actionName"]: a for a in cp.get_pipeline_state(name=pipeline)["stageStates"][1]
               ["actionStates"]}
    trip = actions["Trip"].get("latestExecution") or {}
    assert trip.get("status") == "Failed", f"the failing action reads {trip.get('status')!r}"
    reported = json.loads(trip["errorDetails"]["message"])
    assert reported["note"] == failing_note, f"the failure note arrived as {reported['note']!r}"
    assert reported["bucket"] == bucket, "the job did not name the artifact store bucket"
    job_id = reported["job"]
    assert isinstance(job_id, str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", job_id), (
        f"the job id the function received is not a UUID ({len(str(job_id))} characters)")
    assert trip["errorDetails"].get("code") == "JobFailed", (
        f"the failure type surfaced as {trip['errorDetails'].get('code')!r}")

    details = [d for page in cp.get_paginator("list_action_executions").paginate(
        pipelineName=pipeline, filter={"pipelineExecutionId": done["pipelineExecutionId"]})
        for d in page["actionExecutionDetails"]]
    echo = [d for d in details if d["actionName"] == "Echo"]
    assert [d["status"] for d in echo] == ["Succeeded"], (
        f"the succeeding action ran {[d['status'] for d in echo]!r}")
    variables = echo[0].get("output", {}).get("outputVariables", {})
    assert variables == {"echo": passing, "bucket": bucket}, (
        f"the reported output variables arrived with keys {sorted(variables)!r}")

    code, message = _refused(lambda: cp.put_job_success_result(jobId=job_id))
    assert code == "InvalidJobStateException", f"reporting success on the failed job gave {code!r}"
    assert message.startswith("Job with id ") and message.endswith(" has already terminated"), (
        f"reporting success on the failed job was refused with {message!r}")
    again = cp.get_pipeline_state(name=pipeline)["stageStates"][1]["actionStates"]
    trip_after = {a["actionName"]: a for a in again}["Trip"]["latestExecution"]["status"]
    assert trip_after == "Failed", f"the refused success moved the failed action to {trip_after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
