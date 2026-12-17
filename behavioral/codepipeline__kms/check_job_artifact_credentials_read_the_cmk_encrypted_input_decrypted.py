"""job-artifact-credentials-read-the-cmk-encrypted-input-decrypted."""
from __future__ import annotations

import hashlib
import io
import json
import os
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-artifact-credentials-read-the-cmk-encrypted-input-decrypted"
GROUP = "artifact-encryption"
SERVICES = ["codepipeline", "kms"]

_TAG = "artifact-cmk-decrypt"
_ACTION = "Digest"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}

# The function reads its input artifact with the job's own artifactCredentials and reports the
# digest of what it read, the encryption the read answered with and the key the job named.
_WORKER = '''
import hashlib
import time
import boto3

cp = boto3.client("codepipeline")


def handler(event, context):
    job = event["CodePipeline.job"]
    data = job["data"]
    creds = data["artifactCredentials"]
    reader = boto3.client(
        "s3",
        aws_access_key_id=creds["accessKeyId"],
        aws_secret_access_key=creds["secretAccessKey"],
        aws_session_token=creds["sessionToken"],
    )
    loc = data["inputArtifacts"][0]["location"]["s3Location"]
    got = reader.get_object(Bucket=loc["bucketName"], Key=loc["objectKey"])
    body = got["Body"].read()
    values = {
        "sha256": hashlib.sha256(body).hexdigest(),
        "readSse": got.get("ServerSideEncryption", "-"),
        "readKey": got.get("SSEKMSKeyId", "-"),
        "jobKey": data.get("encryptionKey", {}).get("id", "-"),
        "jobKeyType": data.get("encryptionKey", {}).get("type", "-"),
        "bucket": loc["bucketName"],
        "objectKey": loc["objectKey"],
    }
    for attempt in range(6):
        try:
            cp.put_job_success_result(jobId=job["id"], outputVariables=values)
            return
        except cp.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
'''


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _gone(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _retry_propagation(fn, code: str, *, attempts: int = 10):
    """Call ``fn`` until a freshly created role stops answering ``code`` (IAM propagation)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _stop_and_delete_pipeline(cp, name: str) -> None:
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
    for page in pages:
        for summary in page["pipelineExecutionSummaries"]:
            if summary["status"] == "InProgress":
                cp.stop_pipeline_execution(
                    pipelineName=name,
                    pipelineExecutionId=summary["pipelineExecutionId"],
                    abandon=True,
                    reason="teardown",
                )
    cp.delete_pipeline(name=name)


def _poll(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _failed_stage(cp, pipeline: str, execution_id: str, budget_s: float) -> dict:
    """The stage state reporting ``execution_id`` Failed, polled while the state view lags."""
    def read() -> list[dict]:
        return [
            s for s in cp.get_pipeline_state(name=pipeline)["stageStates"]
            if s.get("latestExecution", {}).get("pipelineExecutionId") == execution_id
            and s["latestExecution"].get("status") == "Failed"
        ]

    return _poll(read, bool, "a stage reporting the failed execution", budget_s)[0]


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 60))


def _settled_rows(cp, pipeline: str, execution_id: str, stage: str, budget_s: float) -> list[dict]:
    """The execution's action runs once ``stage`` has one and none is still InProgress."""
    def read() -> list[dict]:
        pages = cp.get_paginator("list_action_executions").paginate(
            pipelineName=pipeline, filter={"pipelineExecutionId": execution_id}
        )
        return [row for page in pages for row in page["actionExecutionDetails"]]

    return _poll(
        read,
        lambda rows: any(r["stageName"] == stage for r in rows)
        and all(r["status"] != "InProgress" for r in rows),
        f"the action runs of stage {stage}", budget_s,
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With a customer managed key on the artifact store, the job's artifactCredentials read the
    SSE-KMS input artifact decrypted, byte-identical to the source, and the job names that key.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/S3-artifact-encryption.html
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-Lambda.html
    """
    cp = ctx.client("codepipeline")
    kms = ctx.client("kms")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": _TAG}]

    key = kms.create_key(
        Description="sim2real artifact store key",
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    # Registered first so it runs last, after the pipeline and bucket using the key are gone.
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))

    worker_role = ctx.unique_name("sim2real-xsvc-cpkd-fn-")
    iam.create_role(
        RoleName=worker_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag,
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=worker_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=worker_role,
        PolicyName="job-result",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
                "codepipeline:PutJobSuccessResult", "codepipeline:PutJobFailureResult"]}],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=worker_role, PolicyName="job-result"),
        "NoSuchEntity",
    ))
    worker_arn = iam.get_role(RoleName=worker_role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-cpkd-")
    fn_arn = _retry_propagation(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=worker_arn,
            Code={"ZipFile": _zip({"index.py": _WORKER})}, Timeout=60, Tags={"sim2real": _TAG},
        ),
        "InvalidParameterValueException",
    )["FunctionArn"]
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    bucket = ctx.unique_name("sim2real-xsvc-cpkd-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_gone(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    source = _zip({"payload.bin": os.urandom(4096), "name.txt": ctx.unique_name("src-")})
    s3.put_object(Bucket=bucket, Key="incoming/source.zip", Body=source)

    pipeline_role = ctx.unique_name("sim2real-xsvc-cpkd-pl-")
    iam.create_role(
        RoleName=pipeline_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "codepipeline.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag,
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=pipeline_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=pipeline_role,
        PolicyName="cmk-pipeline",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                 "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                            "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"]},
                {"Effect": "Allow", "Resource": key_arn,
                 "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:Encrypt", "kms:DescribeKey"]},
                {"Effect": "Allow", "Resource": fn_arn, "Action": "lambda:InvokeFunction"},
                {"Effect": "Allow", "Resource": "*", "Action": "lambda:ListFunctions"},
            ],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=pipeline_role, PolicyName="cmk-pipeline"),
        "NoSuchEntity",
    ))
    pipeline_role_arn = iam.get_role(RoleName=pipeline_role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no condition for a new role becoming usable; retries below guard.
    time.sleep(8)

    pipeline = ctx.unique_name("sim2real-xsvc-cpkd-")
    declaration = {
        "name": pipeline,
        "roleArn": pipeline_role_arn,
        "artifactStore": {"type": "S3", "location": bucket,
                          "encryptionKey": {"id": key_arn, "type": "KMS"}},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "incoming/source.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}],
            }]},
            {"name": "Inspect", "actions": [{
                "name": _ACTION,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn},
                "inputArtifacts": [{"name": "Src"}],
            }]},
        ],
    }
    _retry_propagation(
        lambda: cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": _TAG}]),
        "InvalidStructureException",
    )
    ctx.on_cleanup(_gone(lambda: _stop_and_delete_pipeline(cp, pipeline), "PipelineNotFoundException"))

    # Creating the pipeline starts its first execution.
    first = _poll(
        lambda: cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"],
        bool, "the pipeline's first execution", _budget(ctx, 120),
    )
    execution_id = first[-1]["pipelineExecutionId"]
    status = None
    for attempt in range(3):
        status = _poll(
            lambda: cp.get_pipeline_execution(
                pipelineName=pipeline, pipelineExecutionId=execution_id
            )["pipelineExecution"]["status"],
            lambda s: s in _TERMINAL, "the pipeline execution", _budget(ctx, 300),
        )
        if status != "Failed" or attempt == 2:
            break
        # A role's first use can lose to IAM propagation; retry the failed stage, bounded.
        failed = _failed_stage(cp, pipeline, execution_id, _budget(ctx, 60))
        cp.retry_stage_execution(
            pipelineName=pipeline, stageName=failed["stageName"],
            pipelineExecutionId=execution_id, retryMode="FAILED_ACTIONS",
        )
    assert status == "Succeeded", f"the pipeline execution ended {status!r}, expected 'Succeeded'"

    rows = _settled_rows(cp, pipeline, execution_id, "Inspect", _budget(ctx, 120))
    done = [r for r in rows if r["actionName"] == _ACTION and r["status"] == "Succeeded"]
    assert done, f"no Succeeded run of the invoke action; rows {[r['status'] for r in rows]!r}"
    got = done[0].get("output", {}).get("outputVariables", {})

    assert (got.get("jobKey"), got.get("jobKeyType")) == (key_arn, "KMS"), (
        f"the job named encryption key type {got.get('jobKeyType')!r}; "
        f"key matches the declared one={got.get('jobKey') == key_arn}"
    )
    assert got.get("bucket") == bucket, "the input artifact is not in the declared artifact store"
    assert got.get("sha256") == hashlib.sha256(source).hexdigest(), (
        "the bytes the job read through artifactCredentials differ from the source object"
    )
    assert (got.get("readSse"), got.get("readKey")) == ("aws:kms", key_arn), (
        f"the job's read answered encryption {got.get('readSse')!r}; "
        f"key matches the declared one={got.get('readKey') == key_arn}"
    )

    stored = s3.head_object(Bucket=bucket, Key=got["objectKey"])
    assert (stored.get("ServerSideEncryption"), stored.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        f"the stored input artifact carries encryption {stored.get('ServerSideEncryption')!r}; "
        f"key matches the declared one={stored.get('SSEKMSKeyId') == key_arn}"
    )
    assert stored["ContentLength"] == len(source), (
        f"the stored input artifact is {stored['ContentLength']} bytes, the source {len(source)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
