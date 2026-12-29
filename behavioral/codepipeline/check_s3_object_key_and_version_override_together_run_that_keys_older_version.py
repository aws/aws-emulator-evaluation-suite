"""s3-object-key-and-version-override-together-run-that-keys-older-version."""
from __future__ import annotations

import hashlib
import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-object-key-and-version-override-together-run-that-keys-older-version"
GROUP = "source-override"
SERVICES = ["codepipeline"]

_TAG = {"Key": "sim2real", "Value": "cp-key-version"}
_DONE = ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, cap_s: float = 300.0):
    """Read until ``done(value)``, at most ``cap_s`` and never past the check's own budget."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _archive(label: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("label.txt", label)
    return buf.getvalue()


def _empty_versioned_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _execution_ids(cp, pipeline: str) -> list:
    return [s["pipelineExecutionId"] for page in
            cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline)
            for s in page["pipelineExecutionSummaries"]]


def _fetched(cp, pipeline: str, execution_id: str):
    """The Source action's row for ``execution_id`` once it is terminal, else None.

    A just-started execution can be unreadable for a moment; that is read as not yet done.
    """
    try:
        rows = [d for page in cp.get_paginator("list_action_executions").paginate(
            pipelineName=pipeline, filter={"pipelineExecutionId": execution_id})
            for d in page["actionExecutionDetails"] if d["actionName"] == "Fetch"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineExecutionNotFoundException":
            return None
        raise
    if rows and rows[0]["status"] in ("Succeeded", "Failed", "Abandoned"):
        return rows[0]
    return None


def _settle_executions(cp, name: str) -> None:
    """Abandon any execution still running, then wait until every one is terminal."""
    try:
        ids = [s["pipelineExecutionId"] for page in
               cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
               for s in page["pipelineExecutionSummaries"] if s["status"] not in _DONE]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for eid in ids:
        cp.stop_pipeline_execution(pipelineName=name, pipelineExecutionId=eid, abandon=True,
                                   reason="check teardown")
    deadline = time.monotonic() + 45
    for eid in ids:
        while cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=eid)[
                "pipelineExecution"]["status"] not in _DONE:
            if time.monotonic() > deadline:
                raise AssertionError(f"pipeline execution {eid} still running after its stop")
            time.sleep(2)


def _first_create(cp, declaration: dict) -> None:
    """A new role is refused as unassumable until IAM propagates it; retry only that, with backoff."""
    delay = 2.0
    for attempt in range(8):
        try:
            cp.create_pipeline(pipeline=declaration,
                               tags=[{"key": "sim2real", "value": "cp-key-version"}])
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (attempt == 7 or err["Code"] != "InvalidStructureException"
                    or "AssumeRole" not in err.get("Message", "")):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _delivered(ctx, cp, s3, pipeline: str, execution_id: str) -> str:
    """The digest of the source artifact ``execution_id`` fetched."""
    row = _wait(ctx, lambda: _fetched(cp, pipeline, execution_id), bool,
                f"the source of execution {execution_id} to be fetched")
    assert row["status"] == "Succeeded", f"the source action of {execution_id} ended {row!r}"
    location = row["output"]["outputArtifacts"][0]["s3location"]
    return _digest(s3.get_object(Bucket=location["bucket"], Key=location["key"])["Body"].read())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """S3_OBJECT_KEY and S3_OBJECT_VERSION_ID overrides sent together run that version of that
    key, while the key alone runs its current version and no override runs the configured key.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/pipelines-trigger-source-overrides.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cpkv-").lower()
    kw = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda: _empty_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    configured = _archive(f"configured {uuid.uuid4().hex}\n")
    older = _archive(f"alternate first {uuid.uuid4().hex}\n")
    newer = _archive(f"alternate second {uuid.uuid4().hex}\n")
    assert len({_digest(configured), _digest(older), _digest(newer)}) == 3, "archives collide"
    s3.put_object(Bucket=bucket, Key="drops/configured.zip", Body=configured)
    older_version = s3.put_object(Bucket=bucket, Key="drops/alternate.zip",
                                  Body=older)["VersionId"]
    newer_version = s3.put_object(Bucket=bucket, Key="drops/alternate.zip",
                                  Body=newer)["VersionId"]
    assert older_version != newer_version, "the second upload did not mint a new version"

    role_name = ctx.unique_name("sim2real-cpkv-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role_name, PolicyName="store", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                       "s3:GetBucketVersioning", "s3:ListBucket"],
            "Resource": [f"arn:{partition}:s3:::{bucket}",
                         f"arn:{partition}:s3:::{bucket}/*"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="store"), "NoSuchEntity"))
    # fixed-wait: an inline policy has no readable propagation state; the source uses it at once
    time.sleep(10)

    pipeline = ctx.unique_name("sim2real-cpkv-")
    declaration = {
        "name": pipeline, "roleArn": role_arn, "pipelineType": "V2", "executionMode": "PARALLEL",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "drops/configured.zip",
                                  "PollForSourceChanges": "false",
                                  "AllowOverrideForS3ObjectKey": "true"},
                "outputArtifacts": [{"name": "Drop"}]}]},
            {"name": "Hold", "actions": [{
                "name": "Review", "runOrder": 1,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"}}]},
        ],
    }
    _first_create(cp, declaration)
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _settle_executions(cp, pipeline))

    initial = _wait(ctx, lambda: _execution_ids(cp, pipeline), bool,
                    "the execution CreatePipeline starts")
    assert len(initial) == 1 and _UUID.fullmatch(initial[0]), f"executions listed: {initial!r}"
    assert _delivered(ctx, cp, s3, pipeline, initial[0]) == _digest(configured), (
        "without an override the source artifact is not the configured key's object")

    key_only = cp.start_pipeline_execution(name=pipeline, sourceRevisions=[
        {"actionName": "Fetch", "revisionType": "S3_OBJECT_KEY",
         "revisionValue": "drops/alternate.zip"}])["pipelineExecutionId"]
    assert _UUID.fullmatch(key_only), f"StartPipelineExecution answered {key_only!r}"
    assert _delivered(ctx, cp, s3, pipeline, key_only) == _digest(newer), (
        "a key-only override did not run the overriding key's current version")

    pinned = cp.start_pipeline_execution(name=pipeline, sourceRevisions=[
        {"actionName": "Fetch", "revisionType": "S3_OBJECT_KEY",
         "revisionValue": "drops/alternate.zip"},
        {"actionName": "Fetch", "revisionType": "S3_OBJECT_VERSION_ID",
         "revisionValue": older_version}])["pipelineExecutionId"]
    assert _UUID.fullmatch(pinned) and pinned != key_only, (
        f"StartPipelineExecution answered {pinned!r}")
    assert _delivered(ctx, cp, s3, pipeline, pinned) == _digest(older), (
        "a key and version override together did not run that key's older version")

    recorded = {e: cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=e)[
        "pipelineExecution"]["artifactRevisions"] for e in (key_only, pinned)}
    revision_ids = {e: [r.get("revisionId") for r in revs] for e, revs in recorded.items()}
    assert revision_ids == {key_only: [newer_version], pinned: [older_version]}, (
        f"the executions recorded source revisions {revision_ids!r}; expected the current "
        f"version for the key-only override and the pinned older one for the pair")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
