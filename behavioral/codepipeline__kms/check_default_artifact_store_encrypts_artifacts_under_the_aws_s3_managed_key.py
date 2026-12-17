"""default-artifact-store-encrypts-artifacts-under-the-aws-s3-managed-key."""
from __future__ import annotations

import hashlib
import io
import json
import os
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-artifact-store-encrypts-artifacts-under-the-aws-s3-managed-key"
GROUP = "artifact-encryption"
SERVICES = ["codepipeline", "kms"]

_TAG = "codepipeline-default-artifact-key"
_DONE = ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled")

_WORKER = '''
import hashlib
import boto3

pipelines = boto3.client("codepipeline")


def handler(event, context):
    job = event["CodePipeline.job"]
    try:
        data = job["data"]
        where = data["inputArtifacts"][0]["location"]["s3Location"]
        granted = data["artifactCredentials"]
        reader = boto3.session.Session(
            aws_access_key_id=granted["accessKeyId"],
            aws_secret_access_key=granted["secretAccessKey"],
            aws_session_token=granted["sessionToken"],
        ).client("s3")
        body = reader.get_object(Bucket=where["bucketName"], Key=where["objectKey"])["Body"].read()
        declared = data.get("encryptionKey") or {}
        pipelines.put_job_success_result(jobId=job["id"], outputVariables={
            "digest": hashlib.sha256(body).hexdigest(),
            "bucket": where["bucketName"],
            "objectKey": where["objectKey"],
            "keyType": declared.get("type", "absent"),
        })
    except Exception as exc:
        pipelines.put_job_failure_result(jobId=job["id"], failureDetails={
            "type": "JobFailed", "message": f"{type(exc).__name__}: {exc}"[:500]})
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
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(2)
        value = read()
    return value


def _retry_propagation(call, is_transient, *, attempts: int = 10):
    """A fresh role is not assumable at once and IAM offers nothing to poll, so retry with backoff."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if attempt == attempts - 1 or not is_transient(exc):
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 15.0)
    raise AssertionError("unreachable")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                 for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if batch:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
            if errors:
                raise AssertionError(f"{len(errors)} object version(s) were not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _service_role(iam, name: str, principal: str, statements: list, ctx) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("worker.py", _WORKER)
    return buf.getvalue()


def _source_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("data.bin", os.urandom(1536))
    return buf.getvalue()


def _stop_if_running(cp, pipeline: str, execution_id: str) -> None:
    status = cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=execution_id)["pipelineExecution"]["status"]
    if status in ("InProgress", "Stopping"):
        cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=execution_id,
                                   abandon=True, reason="check teardown")
        _wait_for(lambda: cp.get_pipeline_execution(
            pipelineName=pipeline, pipelineExecutionId=execution_id)["pipelineExecution"]["status"],
            lambda s: s in _DONE, budget_s=120, what="the stopped execution to settle")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With no artifactStore encryptionKey, CodePipeline writes artifacts SSE-KMS under the account's
    AWS managed aws/s3 key, and the job's artifact credentials read back the bytes the source held.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/S3-artifact-encryption.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-xsvc-cpdef-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is CreateBucket's implicit Region and refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    source = _source_zip()
    s3.put_object(Bucket=bucket, Key="in/source.zip", Body=source)

    fn = ctx.unique_name("sim2real-xsvc-cpdef-")
    fn_role = _service_role(iam, ctx.unique_name("sim2real-xsvc-cpdef-fn-"), "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["codepipeline:PutJobSuccessResult",
                                       "codepipeline:PutJobFailureResult"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"},
    ], ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _retry_propagation(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.13", Role=fn_role, Handler="worker.handler",
            Code={"ZipFile": _package()}, Timeout=30, MemorySize=128, Tags={"sim2real": _TAG},
        )["FunctionArn"],
        lambda e: e.response["Error"]["Code"] == "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipe_role = _service_role(iam, ctx.unique_name("sim2real-xsvc-cpdef-pl-"),
                              "codepipeline.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                    "s3:GetBucketVersioning", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["lambda:InvokeFunction", "lambda:GetFunction"],
         "Resource": fn_arn},
    ], ctx)

    pipeline = ctx.unique_name("sim2real-xsvc-cpdef-")
    declaration = {
        "name": pipeline, "roleArn": pipe_role, "pipelineType": "V2", "executionMode": "QUEUED",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "in/source.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Fetched"}]}]},
            {"name": "Inspect", "actions": [{
                "name": "Inspect",
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda",
                                 "version": "1"},
                "configuration": {"FunctionName": fn},
                "inputArtifacts": [{"name": "Fetched"}],
                "namespace": "Inspected"}]},
        ],
    }
    _retry_propagation(
        lambda: cp.create_pipeline(pipeline=declaration),
        lambda e: e.response["Error"]["Code"] == "InvalidStructureException"
        and "role" in e.response["Error"]["Message"].lower())
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    assert "encryptionKey" not in cp.get_pipeline(name=pipeline)["pipeline"]["artifactStore"], (
        "a pipeline declared without encryptionKey must not read one back")

    # CreatePipeline starts the first execution itself.
    runs = _wait_for(lambda: cp.list_pipeline_executions(pipelineName=pipeline)
                     ["pipelineExecutionSummaries"], lambda r: len(r) >= 1,
                     budget_s=120, what="the execution CreatePipeline starts")
    execution_id = runs[0]["pipelineExecutionId"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(cp, pipeline, execution_id),
                             "PipelineNotFoundException", "PipelineExecutionNotFoundException"))
    status = _wait_for(lambda: cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=execution_id)["pipelineExecution"]["status"],
        lambda s: s in _DONE, budget_s=400, what=f"execution of {pipeline!r} to finish")
    actions = cp.list_action_executions(
        pipelineName=pipeline, filter={"pipelineExecutionId": execution_id})["actionExecutionDetails"]
    assert status == "Succeeded", (
        f"expected the execution to succeed, got {status!r}; actions: "
        f"{[(a['actionName'], a['status'], a.get('output', {}).get('executionResult')) for a in actions]!r}")

    inspect = [a for a in actions if a["actionName"] == "Inspect"]
    assert len(inspect) == 1, f"expected one Inspect action execution, got {len(inspect)}"
    reported = inspect[0]["output"]["outputVariables"]
    assert reported["digest"] == hashlib.sha256(source).hexdigest(), (
        f"the artifact read with the job's credentials hashed to {reported['digest']!r}, "
        f"not the {hashlib.sha256(source).hexdigest()!r} of the source object")
    assert reported["bucket"] == bucket, (
        f"the input artifact sat in bucket {reported['bucket']!r}, expected the artifact store {bucket!r}")
    assert reported["keyType"] == "absent", (
        f"job data carried an encryptionKey of type {reported['keyType']!r} for a pipeline with none")

    head = s3.head_object(Bucket=bucket, Key=reported["objectKey"])
    assert head.get("ServerSideEncryption") == "aws:kms", (
        f"artifact ServerSideEncryption was {head.get('ServerSideEncryption')!r}, expected 'aws:kms'")
    used = head["SSEKMSKeyId"]
    target = kms.describe_key(KeyId="alias/aws/s3")["KeyMetadata"]
    assert used == target["Arn"], (
        f"artifact key {used!r} is not the key alias/aws/s3 names ({target['Arn']!r})")
    assert target["KeyManager"] == "AWS", (
        f"alias/aws/s3 names a key managed by {target['KeyManager']!r}, expected 'AWS'")
    assert target["KeySpec"] == "SYMMETRIC_DEFAULT", (
        f"the artifact key's KeySpec is {target['KeySpec']!r}, expected 'SYMMETRIC_DEFAULT'")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
