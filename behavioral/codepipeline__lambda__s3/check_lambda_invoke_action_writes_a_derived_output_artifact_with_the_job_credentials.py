"""lambda-invoke-action-writes-a-derived-output-artifact-with-the-job-credentials."""
from __future__ import annotations

import hashlib
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-invoke-action-writes-a-derived-output-artifact-with-the-job-credentials"
GROUP = "cross-service"
SERVICES = ["codepipeline", "lambda", "s3"]

_WORKER = '''
import hashlib, io, time, zipfile
import boto3
from botocore.exceptions import ClientError

pipeline = boto3.client("codepipeline")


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
    data = job["data"]
    try:
        creds = data["artifactCredentials"]
        store = boto3.client(
            "s3",
            aws_access_key_id=creds["accessKeyId"],
            aws_secret_access_key=creds["secretAccessKey"],
            aws_session_token=creds["sessionToken"],
        )
        where = data["inputArtifacts"][0]["location"]["s3Location"]
        blob = store.get_object(Bucket=where["bucketName"], Key=where["objectKey"])["Body"].read()
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            payload = zf.read("payload.txt")
        salt = data["actionConfiguration"]["configuration"]["UserParameters"].encode()
        digest = hashlib.sha256(salt + payload).hexdigest()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as zf:
            zf.writestr("digest.txt", digest)
        dest = data["outputArtifacts"][0]["location"]["s3Location"]
        store.put_object(Bucket=dest["bucketName"], Key=dest["objectKey"], Body=out.getvalue())
    except Exception as exc:
        _settle(pipeline.put_job_failure_result, jobId=job["id"],
                failureDetails={"type": "JobFailed", "message": f"{type(exc).__name__}: {exc}"[:900]})
        return
    _settle(pipeline.put_job_success_result, jobId=job["id"], outputVariables={"digest": digest})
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda invoke action reads its input artifact and writes its output artifact through the
    job's artifact credentials alone; the object CodePipeline records holds the derived bytes.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-Lambda.html
    """
    s3, iam = ctx.client("s3"), ctx.client("iam")
    lam, cp = ctx.client("lambda"), ctx.client("codepipeline")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left - 60.0))

    source = _bucket(ctx, s3, "sim2real-xsvc-cpsrc-", versioned=True)
    store = _bucket(ctx, s3, "sim2real-xsvc-cpart-", versioned=False)
    payload = hashlib.sha256(ctx.unique_name("payload").encode()).hexdigest().encode()
    salt = ctx.unique_name("salt")
    s3.put_object(Bucket=source, Key="in.zip", Body=_zip_of("payload.txt", payload))

    # The function's own role may only report job results: every artifact byte it moves
    # must travel on the credentials CodePipeline hands it in the job.
    worker_role = _role(ctx, iam, "sim2real-xsvc-cpl-fn-", "lambda.amazonaws.com", [{
        "Effect": "Allow", "Action": ["codepipeline:PutJobSuccessResult",
                                      "codepipeline:PutJobFailureResult"], "Resource": "*"}])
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
                "outputArtifacts": [{"name": "Raw"}]}]},
            {"name": "Derive", "actions": [{
                "name": "Hash", "runOrder": 1,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda",
                                 "version": "1"},
                "configuration": {"FunctionName": fn, "UserParameters": salt},
                "inputArtifacts": [{"name": "Raw"}],
                "outputArtifacts": [{"name": "Hashed"}]}]},
        ],
    }
    _retry_on(("InvalidStructureException",), lambda: cp.create_pipeline(
        pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}]))
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(cp, name), "PipelineNotFoundException"))

    # Creating a pipeline starts its first execution on the object already in the source bucket.
    listed = _poll(lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
                   lambda xs: len(xs) >= 1, 60.0, "the pipeline's first execution")
    execution_id = listed[-1]["pipelineExecutionId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        execution_id), f"execution id has an unexpected form: {execution_id!r}"
    final = _poll(lambda: cp.get_pipeline_execution(pipelineName=name,
                                                    pipelineExecutionId=execution_id),
                  lambda r: r["pipelineExecution"]["status"] not in _RUNNING, budget,
                  "a terminal execution status")["pipelineExecution"]
    details = cp.list_action_executions(
        pipelineName=name, filter={"pipelineExecutionId": execution_id})["actionExecutionDetails"]
    hashing = [d for d in details if d["actionName"] == "Hash"]
    assert final["status"] == "Succeeded", (
        f"execution ended {final['status']!r}; Hash action records: "
        f"{[(d['status'], d.get('output', {}).get('executionResult')) for d in hashing]!r}")
    assert len(hashing) == 1, f"expected one Hash action execution, got {len(hashing)}"
    hashed = hashing[0]

    expected = hashlib.sha256(salt.encode() + payload).hexdigest()
    variables = hashed["output"].get("outputVariables", {})
    assert variables == {"digest": expected}, (
        f"output variables {variables!r}, expected the digest of the source payload and the salt")

    inputs = hashed["input"]["inputArtifacts"]
    assert [a["name"] for a in inputs] == ["Raw"], f"input artifacts {inputs!r}"
    assert inputs[0]["s3location"]["bucket"] == store, (
        f"input artifact sits in {inputs[0]['s3location']['bucket']!r}, not the artifact store")
    outputs = hashed["output"]["outputArtifacts"]
    assert [a["name"] for a in outputs] == ["Hashed"], f"output artifacts {outputs!r}"
    where = outputs[0]["s3location"]
    assert where["bucket"] == store, f"output artifact sits in {where['bucket']!r}, not the store"

    # The terminal read is the object itself, fetched from S3 with the check's own credentials.
    blob = s3.get_object(Bucket=where["bucket"], Key=where["key"])["Body"].read()
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        names = zf.namelist()
        written = zf.read("digest.txt").decode() if "digest.txt" in names else None
    assert names == ["digest.txt"], f"output artifact holds {names!r}, expected only digest.txt"
    assert written == expected, f"output artifact digest {written!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
