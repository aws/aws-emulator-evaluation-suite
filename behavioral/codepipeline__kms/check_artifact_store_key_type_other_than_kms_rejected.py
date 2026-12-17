"""artifact-store-key-type-other-than-kms-rejected."""
from __future__ import annotations

import copy
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "artifact-store-key-type-other-than-kms-rejected"
GROUP = "artifact-encryption"
SERVICES = ["codepipeline", "kms"]

_TAG = "artifact-key-type"
_BAD_TYPE = "AES256"


def _zip(name: str, body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, body)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 60))


def _pipeline_names(cp) -> set[str]:
    return {
        p["name"]
        for page in cp.get_paginator("list_pipelines").paginate()
        for p in page["pipelines"]
    }


def _source_runs(cp, pipeline: str, execution_id: str) -> list[dict]:
    """The source action's runs in ``execution_id``, oldest first."""
    rows = cp.list_action_executions(
        pipelineName=pipeline, filter={"pipelineExecutionId": execution_id}
    )["actionExecutionDetails"]
    return sorted((r for r in rows if r["actionName"] == "Fetch"), key=lambda r: r["startTime"])


def _ended_after(runs: list[dict], seen: int) -> bool:
    return len(runs) > seen and runs[-1]["status"] in ("Succeeded", "Failed")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePipeline refuses an artifact store encryptionKey whose type is not KMS; the same
    declaration with type KMS is accepted and its source artifact is written under that key.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_EncryptionKey.html
    """
    cp = ctx.client("codepipeline")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": _TAG}]

    key = kms.create_key(
        Description="sim2real artifact key type",
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    # Registered first so it runs last, after the pipeline and bucket using the key are gone.
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))

    bucket = ctx.unique_name("sim2real-xsvc-cpkt-")
    pipeline_role = ctx.unique_name("sim2real-xsvc-cpkt-pl-")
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
        PolicyName="key-type-pipeline",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                 "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                            "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"]},
                {"Effect": "Allow", "Resource": key_arn,
                 "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:Encrypt", "kms:DescribeKey"]},
            ],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=pipeline_role, PolicyName="key-type-pipeline"),
        "NoSuchEntity",
    ))
    pipeline_role_arn = iam.get_role(RoleName=pipeline_role)["Role"]["Arn"]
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
    s3.put_object(Bucket=bucket, Key="upload/site.zip", Body=_zip("index.txt", "key type"))

    # fixed-wait: IAM exposes no condition for a new role becoming usable; retries below guard.
    time.sleep(8)

    pipeline = ctx.unique_name("sim2real-xsvc-cpkt-")
    valid = {
        "name": pipeline,
        "roleArn": pipeline_role_arn,
        "artifactStore": {"type": "S3", "location": bucket,
                          "encryptionKey": {"id": key_arn, "type": "KMS"}},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "upload/site.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}],
            }]},
            {"name": "Hold", "actions": [{
                "name": "Wait",
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"},
            }]},
        ],
    }
    broken = copy.deepcopy(valid)
    broken["artifactStore"]["encryptionKey"]["type"] = _BAD_TYPE

    got = _refusal(lambda: cp.create_pipeline(pipeline=broken))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at "
        "'pipeline.artifactStore.encryptionKey.type' failed to satisfy constraint: "
        "Member must satisfy enum value set: [KMS]",
    ), f"an encryptionKey of type {_BAD_TYPE!r} was refused with {got!r}"
    assert pipeline not in _pipeline_names(cp), (
        "the refused declaration left a pipeline of that name in ListPipelines"
    )

    _retry_propagation(
        lambda: cp.create_pipeline(pipeline=valid, tags=[{"key": "sim2real", "value": _TAG}]),
        "InvalidStructureException",
    )
    ctx.on_cleanup(_gone(lambda: _stop_and_delete_pipeline(cp, pipeline), "PipelineNotFoundException"))
    store = cp.get_pipeline(name=pipeline)["pipeline"]["artifactStore"]
    assert store.get("encryptionKey") == {"id": key_arn, "type": "KMS"}, (
        f"the accepted artifact store reads back with key type "
        f"{store.get('encryptionKey', {}).get('type')!r}"
    )

    # Creating the pipeline starts its first execution; its source action runs before the hold.
    execution_id = _poll(
        lambda: cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"],
        bool, "the pipeline's first execution", _budget(ctx, 120),
    )[-1]["pipelineExecutionId"]
    runs: list[dict] = []
    for attempt in range(3):
        seen = len(runs)
        runs = _poll(lambda: _source_runs(cp, pipeline, execution_id),
                     lambda r: _ended_after(r, seen), "the source action", _budget(ctx, 240))
        if runs[-1]["status"] == "Succeeded" or attempt == 2:
            break
        # A role's first use can lose to IAM propagation; retry the failed stage, bounded.
        time.sleep(2)
        cp.retry_stage_execution(
            pipelineName=pipeline, stageName="Source",
            pipelineExecutionId=execution_id, retryMode="FAILED_ACTIONS",
        )
    last = runs[-1]
    assert last["status"] == "Succeeded", (
        f"the source action ended {last['status']!r}: "
        f"{last.get('output', {}).get('executionResult', {})!r}"
    )
    location = last["output"]["outputArtifacts"][0]["s3location"]
    assert location["bucket"] == bucket, "the source artifact is not in the declared artifact store"
    stored = s3.head_object(Bucket=bucket, Key=location["key"])
    assert (stored.get("ServerSideEncryption"), stored.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        f"the source artifact carries encryption {stored.get('ServerSideEncryption')!r}; "
        f"key matches the declared one={stored.get('SSEKMSKeyId') == key_arn}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
