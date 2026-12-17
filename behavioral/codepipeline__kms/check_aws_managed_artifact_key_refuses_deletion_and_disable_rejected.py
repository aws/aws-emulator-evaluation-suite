"""aws-managed-artifact-key-refuses-deletion-and-disable-rejected."""
from __future__ import annotations

import io
import json
import os
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-managed-artifact-key-refuses-deletion-and-disable-rejected"
GROUP = "artifact-encryption"
SERVICES = ["codepipeline", "kms"]

_TAG = "codepipeline-managed-artifact-key"
_DONE = ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled")


def _refusal(call, undo):
    """``(code, message)`` of the refused ``call``; an acceptance is undone, then raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    undo()
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retire_own_key(kms, key_id: str) -> None:
    """Schedule the check's own key for deletion unless the body already did."""
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data",
      "plane:control")
def run(ctx) -> None:
    """The AWS managed key that encrypts a default artifact store cannot be scheduled for deletion
    or disabled, and stays enabled; the same calls succeed on a customer managed key.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/S3-artifact-encryption.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-cpmgd-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is CreateBucket's implicit Region and refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="in/source.zip", Body=_source_zip())

    role = _service_role(iam, ctx.unique_name("sim2real-xsvc-cpmgd-"), "codepipeline.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                    "s3:GetBucketVersioning", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
    ], ctx)
    pipeline = ctx.unique_name("sim2real-xsvc-cpmgd-")
    declaration = {
        "name": pipeline, "roleArn": role, "pipelineType": "V2", "executionMode": "QUEUED",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "in/source.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Fetched"}]}]},
            {"name": "Hold", "actions": [{
                "name": "Hold",
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"}}]},
        ],
    }
    _retry_propagation(
        lambda: cp.create_pipeline(pipeline=declaration),
        lambda e: e.response["Error"]["Code"] == "InvalidStructureException"
        and "role" in e.response["Error"]["Message"].lower())
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))

    runs = _wait_for(lambda: cp.list_pipeline_executions(pipelineName=pipeline)
                     ["pipelineExecutionSummaries"], lambda r: len(r) >= 1,
                     budget_s=120, what="the execution CreatePipeline starts")
    execution_id = runs[0]["pipelineExecutionId"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(cp, pipeline, execution_id),
                             "PipelineNotFoundException", "PipelineExecutionNotFoundException"))

    def _fetch():
        details = cp.list_action_executions(
            pipelineName=pipeline, filter={"pipelineExecutionId": execution_id}
        )["actionExecutionDetails"]
        return [a for a in details if a["actionName"] == "Fetch" and a["status"] != "InProgress"]

    fetched = _wait_for(_fetch, lambda f: len(f) == 1, budget_s=300,
                        what="the source action to finish")[0]
    assert fetched["status"] == "Succeeded", f"the source action ended {fetched['status']!r}"
    location = fetched["output"]["outputArtifacts"][0]["s3location"]
    head = s3.head_object(Bucket=location["bucket"], Key=location["key"])
    assert head.get("ServerSideEncryption") == "aws:kms", (
        f"artifact ServerSideEncryption was {head.get('ServerSideEncryption')!r}, expected 'aws:kms'")
    managed = kms.describe_key(KeyId=head["SSEKMSKeyId"])["KeyMetadata"]
    assert managed["KeyManager"] == "AWS", (
        f"the default artifact key is managed by {managed['KeyManager']!r}, expected 'AWS'")
    managed_id, managed_arn = managed["KeyId"], managed["Arn"]
    caller = ctx.client("sts").get_caller_identity()["Arn"]

    own = kms.create_key(Description="sim2real customer managed neighbour key",
                         Tags=[{"TagKey": "sim2real", "TagValue": _TAG}])["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_teardown(lambda: _retire_own_key(kms, own), "NotFoundException"))

    got = _refusal(lambda: kms.schedule_key_deletion(KeyId=managed_id, PendingWindowInDays=7),
                   lambda: kms.cancel_key_deletion(KeyId=managed_id))
    denial = (f"User: {caller} is not authorized to perform: kms:ScheduleKeyDeletion on resource: "
              f"{managed_arn} because no resource-based policy allows the kms:ScheduleKeyDeletion action")
    assert got == ("AccessDeniedException", denial), (
        f"ScheduleKeyDeletion on the AWS managed key answered {got!r}")
    got = _refusal(lambda: kms.disable_key(KeyId=managed_id),
                   lambda: kms.enable_key(KeyId=managed_id))
    denial = (f"User: {caller} is not authorized to perform: kms:DisableKey on resource: "
              f"{managed_arn} because no resource-based policy allows the kms:DisableKey action")
    assert got == ("AccessDeniedException", denial), (
        f"DisableKey on the AWS managed key answered {got!r}")

    after = kms.describe_key(KeyId=managed_id)["KeyMetadata"]
    assert (after["KeyState"], after.get("DeletionDate")) == ("Enabled", None), (
        f"the refused calls changed the managed key: state {after['KeyState']!r}, "
        f"deletion date {after.get('DeletionDate')!r}")
    again = s3.head_object(Bucket=location["bucket"], Key=location["key"])
    assert again["SSEKMSKeyId"] == head["SSEKMSKeyId"], "the artifact's key changed after the refusals"

    kms.disable_key(KeyId=own)
    assert kms.describe_key(KeyId=own)["KeyMetadata"]["KeyState"] == "Disabled", (
        "DisableKey on the customer managed key did not leave it Disabled")
    kms.schedule_key_deletion(KeyId=own, PendingWindowInDays=7)
    state = kms.describe_key(KeyId=own)["KeyMetadata"]["KeyState"]
    assert state == "PendingDeletion", f"the customer managed key is {state!r}, expected PendingDeletion"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
