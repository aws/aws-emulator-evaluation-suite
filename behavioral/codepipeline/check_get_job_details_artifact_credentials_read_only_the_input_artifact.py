"""get-job-details-artifact-credentials-read-only-the-input-artifact."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-job-details-artifact-credentials-read-only-the-input-artifact"
GROUP = "job-details"
SERVICES = ["codepipeline"]

_SRC_KEY = "drop/payload.zip"
_SEEN = "dispatched/"
_ACTION = "ReadArtifact"

# The function records the job id and the input artifact location it was handed, never credentials.
_HANDLER = """
import json
import boto3

_s3 = boto3.client("s3")


def handler(event, context):
    job = event["CodePipeline.job"]
    data = job["data"]
    bucket = data["actionConfiguration"]["configuration"]["UserParameters"]
    where = [a["location"]["s3Location"] for a in data.get("inputArtifacts", [])]
    _s3.put_object(Bucket=bucket, Key="dispatched/" + job["id"], Body=json.dumps(where).encode())
    return {"job": job["id"]}
"""


def _refused(fn) -> tuple[str, str]:
    """(code, message) ``fn`` was refused with; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _swallow_missing(undo, *codes: str):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _archive(member: str, text: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(member, text)
    return raw.getvalue()


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors", [])
            if left:
                raise AssertionError(f"{len(left)} version(s) survived DeleteObjects: {left[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _reap_log_group(logs, name: str, reads: int = 3, budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(2)


def _role(ctx, iam, principal: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-cpjd-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda r=name: _remove_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="scoped",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return arn


def _while_role_settles(fn, codes: tuple):
    """Call ``fn``, retrying a bounded number of times while a new role is not yet usable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _first_dispatch(ctx, s3, bucket: str, budget_s: float = 240.0) -> tuple[str, list]:
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    while True:
        listed = s3.list_objects_v2(Bucket=bucket, Prefix=_SEEN).get("Contents", [])
        if listed:
            key = listed[0]["Key"]
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            return key[len(_SEEN):], json.loads(body)
        if time.monotonic() > deadline:
            raise AssertionError(f"the function received no job within {budget_s}s")
        time.sleep(2)


def _terminal(ctx, cp, pipeline: str, exec_id: str, budget_s: float = 180.0) -> str:
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    while True:
        state = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=exec_id)[
            "pipelineExecution"]["status"]
        if state in ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {state!r} after {budget_s}s")
        time.sleep(2)


def _abandon_running(cp, pipeline: str) -> None:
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


def _job_client(ctx, details: dict, service: str):
    creds = details["data"]["artifactCredentials"]
    for field in ("accessKeyId", "secretAccessKey", "sessionToken"):
        assert creds.get(field), f"artifactCredentials has no {field}"
    return ctx.client(service, creds={"aws_access_key_id": creds["accessKeyId"],
                                      "aws_secret_access_key": creds["secretAccessKey"],
                                      "aws_session_token": creds["sessionToken"]})


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetJobDetails hands a running job its input artifact's location and session credentials
    that read that artifact's bytes; a repeated call hands working credentials again, and the
    credentials are refused the source object outside the artifact.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cp = ctx.client("codepipeline")

    bucket = ctx.unique_name("sim2real-cpjd-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_swallow_missing(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    source_bytes = _archive("readme.txt", f"artifact for {bucket}\n")
    s3.put_object(Bucket=bucket, Key=_SRC_KEY, Body=source_bytes)

    fn_name = ctx.unique_name("sim2real-cpjd-fn-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    fn_role = _role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/{_SEEN}*"}])
    pipe_role = _role(ctx, iam, "codepipeline.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning", "s3:PutObject",
                    "s3:GetBucketLocation", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"}])

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _while_role_settles(lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Handler="index.handler", Role=fn_role,
        Code={"ZipFile": _archive("index.py", _HANDLER)}, Timeout=30, MemorySize=128,
        Tags={"sim2real": CHECK}), ("InvalidParameterValueException",))
    ctx.on_cleanup(_swallow_missing(lambda: lam.delete_function(FunctionName=fn_name),
                                    "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipeline = ctx.unique_name("sim2real-cpjd-pipe-")[:100]
    decl = {
        "name": pipeline, "roleArn": pipe_role,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Pull",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SRC_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Payload"}]}]},
            {"name": "Inspect", "actions": [{
                "name": _ACTION,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn_name, "UserParameters": bucket},
                "inputArtifacts": [{"name": "Payload"}]}]},
        ],
    }
    _while_role_settles(lambda: cp.create_pipeline(pipeline=decl, tags=[{"key": "sim2real", "value": CHECK}]),
                        ("InvalidStructureException",))
    ctx.on_cleanup(_swallow_missing(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _abandon_running(cp, pipeline))

    job_id, event_locations = _first_dispatch(ctx, s3, bucket)

    first = cp.get_job_details(jobId=job_id)["jobDetails"]
    assert first["id"] == job_id, "GetJobDetails answered for a different job id"
    inputs = first["data"]["inputArtifacts"]
    assert [a["name"] for a in inputs] == ["Payload"], f"input artifacts were {[a['name'] for a in inputs]!r}"
    location = inputs[0]["location"]
    assert location["type"] == "S3", f"input artifact location type was {location['type']!r}"
    where = location["s3Location"]
    assert where["bucketName"] == bucket, "the input artifact is not in the pipeline's artifact store"
    assert event_locations == [where], (
        f"the function was handed {event_locations!r}, GetJobDetails reports {where!r}")
    assert where["objectKey"] != _SRC_KEY, "the input artifact should be a copy, not the source object"

    reader = _job_client(ctx, first, "s3")
    fetched = reader.get_object(Bucket=bucket, Key=where["objectKey"])["Body"].read()
    assert fetched == source_bytes, (
        f"the artifact read with the job's credentials holds {len(fetched)} bytes, "
        f"the source object {len(source_bytes)}")

    again = cp.get_job_details(jobId=job_id)["jobDetails"]
    assert again["data"]["inputArtifacts"][0]["location"]["s3Location"] == where, (
        "a repeated GetJobDetails reported a different input artifact location")
    reread = _job_client(ctx, again, "s3").get_object(Bucket=bucket, Key=where["objectKey"])["Body"].read()
    assert reread == source_bytes, "credentials from the repeated GetJobDetails did not read the artifact"

    code, message = _refused(lambda: reader.get_object(Bucket=bucket, Key=_SRC_KEY))
    assert code == "AccessDenied", (
        f"reading the source object outside the artifact with the job's credentials gave {code!r}")
    # The message names the session and the object between these; only the frame is graded.
    assert message.startswith("User: ") and message.endswith(
        " because no session policy allows the s3:GetObject action"), (
        f"the refusal should say no session policy allows s3:GetObject, it read {message!r}")

    cp.put_job_success_result(jobId=job_id)
    exec_id = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"][0][
        "pipelineExecutionId"]
    ended = _terminal(ctx, cp, pipeline, exec_id)
    assert ended == "Succeeded", f"the execution ended {ended!r} after the job reported success"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
