"""put-job-success-continuation-token-with-output-variables-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-job-success-continuation-token-with-output-variables-rejected"
GROUP = "job-results"
SERVICES = ["codepipeline"]

_SRC_KEY = "input/bundle.zip"
_JOB_PREFIX = "seen-jobs/"
_STAGE = "Invoke"
_ACTION = "RecordJob"

# The function writes one object per job it receives, holding the continuation token it was handed.
_HANDLER = """
import json
import boto3

_s3 = boto3.client("s3")


def handler(event, context):
    job = event["CodePipeline.job"]
    data = job["data"]
    bucket = data["actionConfiguration"]["configuration"]["UserParameters"]
    body = json.dumps({"continuationToken": data.get("continuationToken")})
    _s3.put_object(Bucket=bucket, Key="seen-jobs/" + job["id"], Body=body.encode())
    return {"recorded": job["id"]}
"""


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _zip_bytes(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return buf.getvalue()


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    pager = s3.get_paginator("list_object_versions")
    for page in pager.paginate(Bucket=bucket):
        batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                 for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if batch:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors", [])
            if errors:
                raise AssertionError(f"{len(errors)} object version(s) were not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _reap_log_group(logs, name: str, reads: int = 3, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _make_role(ctx, iam, service: str, statements: list) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-cpct-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=name: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return name, arn


def _retry_new_role(fn, codes: tuple):
    """Retry ``fn`` while a just-created role is not yet assumable (bounded, backing off)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _jobs_seen(s3, bucket: str) -> dict:
    out = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_JOB_PREFIX):
        for obj in page.get("Contents", []):
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            out[obj["Key"][len(_JOB_PREFIX):]] = json.loads(body)
    return out


def _wait_jobs(ctx, s3, bucket: str, count: int, budget_s: float = 240.0) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    while True:
        seen = _jobs_seen(s3, bucket)
        if len(seen) >= count:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"expected {count} job(s) delivered to the function, saw {len(seen)}")
        time.sleep(2)


def _settled_action_runs(ctx, cp, pipeline: str, exec_id: str, budget_s: float = 90.0) -> list:
    """The action's executions once the listing shows none still in progress."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    while True:
        runs = []
        for page in cp.get_paginator("list_action_executions").paginate(
                pipelineName=pipeline, filter={"pipelineExecutionId": exec_id}):
            runs.extend(r for r in page["actionExecutionDetails"] if r["actionName"] == _ACTION)
        if runs and all(r["status"] != "InProgress" for r in runs):
            return runs
        if time.monotonic() > deadline:
            return runs
        time.sleep(2)


def _wait_execution(ctx, cp, pipeline: str, exec_id: str, budget_s: float = 180.0) -> str:
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    while True:
        status = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=exec_id)[
            "pipelineExecution"]["status"]
        if status in ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline execution still {status!r} after {budget_s}s")
        time.sleep(2)


def _stop_running(cp, pipeline: str) -> None:
    try:
        summaries = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for summary in summaries:
        if summary["status"] in ("InProgress", "Stopping"):
            try:
                cp.stop_pipeline_execution(pipelineName=pipeline,
                                           pipelineExecutionId=summary["pipelineExecutionId"],
                                           abandon=True, reason="teardown")
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                         "DuplicatedStopRequestException"):
                    raise


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutJobSuccessResult refuses outputVariables beside a continuation token, while the token alone
    re-dispatches the action as a new job carrying it, and variables land only on the final result.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cp = ctx.client("codepipeline")

    bucket = ctx.unique_name("sim2real-cpct-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=_SRC_KEY, Body=_zip_bytes("note.txt", "continuation probe\n"))

    fn_name = ctx.unique_name("sim2real-cpct-fn-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    _, fn_role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/{_JOB_PREFIX}*"}])
    _, pipe_role = _make_role(ctx, iam, "codepipeline.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning", "s3:PutObject",
                    "s3:GetBucketLocation", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"}])

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _retry_new_role(lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Handler="index.handler", Role=fn_role,
        Code={"ZipFile": _zip_bytes("index.py", _HANDLER)}, Timeout=30, MemorySize=128,
        Tags={"sim2real": CHECK}), ("InvalidParameterValueException",))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipeline = ctx.unique_name("sim2real-cpct-pipe-")[:100]
    decl = {
        "name": pipeline, "roleArn": pipe_role,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SRC_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Bundle"}]}]},
            {"name": _STAGE, "actions": [{
                "name": _ACTION, "namespace": "Recorded",
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn_name, "UserParameters": bucket},
                "inputArtifacts": [{"name": "Bundle"}]}]},
        ],
    }
    _retry_new_role(lambda: cp.create_pipeline(pipeline=decl, tags=[{"key": "sim2real", "value": CHECK}]),
                    ("InvalidStructureException",))
    ctx.on_cleanup(_gone_ok(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _stop_running(cp, pipeline))

    first = _wait_jobs(ctx, s3, bucket, 1)
    assert len(first) == 1, f"expected one job before any result was reported, saw {len(first)}"
    job_one, payload_one = next(iter(first.items()))
    assert payload_one == {"continuationToken": None}, (
        f"the first job should carry no continuation token, the function saw {payload_one!r}")

    token = "probe-step-2"
    got = _refusal(lambda: cp.put_job_success_result(
        jobId=job_one, continuationToken=token, outputVariables={"refusedKey": "refusedValue"}))
    assert got == ("ValidationException",
                   "A job can not contain both a continuation token and output variables."), (
        f"a continuation token beside outputVariables gave {got!r}")

    # The legal neighbour: the same token without variables is accepted and re-dispatches the action.
    cp.put_job_success_result(jobId=job_one, continuationToken=token)
    both = _wait_jobs(ctx, s3, bucket, 2)
    later = {jid: body for jid, body in both.items() if jid != job_one}
    assert len(later) == 1, f"expected exactly one continuation job, saw {len(later)}: {later!r}"
    job_two, payload_two = next(iter(later.items()))
    assert payload_two == {"continuationToken": token}, (
        f"the continuation job should carry the token {token!r}, the function saw {payload_two!r}")

    cp.put_job_success_result(jobId=job_two, outputVariables={"finalKey": "finalValue"})
    exec_id = cp.get_pipeline_state(name=pipeline)["stageStates"][0]["latestExecution"][
        "pipelineExecutionId"]
    status = _wait_execution(ctx, cp, pipeline, exec_id)
    assert status == "Succeeded", f"the pipeline execution ended {status!r} after the final result"

    runs = _settled_action_runs(ctx, cp, pipeline, exec_id)
    statuses = [r["status"] for r in runs]
    assert statuses and set(statuses) == {"Succeeded"}, f"the {_ACTION} action executions were {statuses!r}"
    published = {}
    for r in runs:
        published.update(r["output"].get("outputVariables", {}))
    assert published == {"finalKey": "finalValue"}, (
        f"only the final result's variables should be published, the action output holds {published!r}")
    assert len(_jobs_seen(s3, bucket)) == 2, "a further job was dispatched after the final result"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
