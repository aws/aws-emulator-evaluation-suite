"""s3-copy-and-multipart-completion-events-start-the-pipeline-on-each-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-copy-and-multipart-completion-events-start-the-pipeline-on-each-version"
GROUP = "event-driven-start"
SERVICES = ["codepipeline", "events", "s3"]

_LABEL = "s3-copy-mpu-event-start"
_WATCHED = "deliver/artifact.zip"
_STAGED = "staging/artifact.zip"
# S3 begins sending a bucket's events minutes after EventBridge is enabled on it.
_WARM_UP_S = 600.0
_SETTLE_S = 300.0
_EXEC_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 120))


def _drop_bucket(s3, bucket: str) -> None:
    """Uploads, versions and markers go first; S3 refuses to delete a bucket holding any."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if failed:
                raise AssertionError(f"{len(failed)} version(s) were not deleted: {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, iam, principal: str, allow: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-s3mp-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": allow}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _make_pipeline(ctx, cp, spec: dict) -> None:
    """A role created moments ago is refused as not assumable until IAM propagates it."""
    deadline = time.monotonic() + _remaining(ctx, 150)
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=spec, tags=[{"key": "sim2real", "value": _LABEL}])
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidStructureException"
                    or "AssumeRole" not in err["Message"] or time.monotonic() > deadline):
                raise
        time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
    raise AssertionError("CreatePipeline kept refusing the new role after 10 attempts")


def _runs(cp, pipeline: str) -> list:
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline)
    return [s for page in pages for s in page["pipelineExecutionSummaries"]]


def _stop_all(cp, pipeline: str) -> None:
    """Abandon what the approval gate holds, then wait for every execution to settle."""
    for summary in _runs(cp, pipeline):
        if summary["status"] == "InProgress":
            try:
                cp.stop_pipeline_execution(
                    pipelineName=pipeline, pipelineExecutionId=summary["pipelineExecutionId"],
                    abandon=True, reason="finished")
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "PipelineExecutionNotStoppableException":
                    raise
    deadline = time.monotonic() + 90
    while True:
        moving = [s["pipelineExecutionId"] for s in _runs(cp, pipeline)
                  if s["status"] in ("InProgress", "Stopping")]
        if not moving:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(moving)} execution(s) never settled after the stop")
        time.sleep(2)


def _version_id(made: dict, earlier: set) -> str:
    """A write to a versioned bucket mints a non-empty version id of at most 1024 characters."""
    version = made.get("VersionId")
    assert isinstance(version, str) and 0 < len(version) <= 1024 and version != "null", (
        f"the write returned version id {version!r} on a versioned bucket")
    assert version not in earlier, "the write reused an earlier version id"
    return version


def _execution_id(summary: dict) -> str:
    execution = summary["pipelineExecutionId"]
    assert _EXEC_ID.fullmatch(execution), f"execution id {execution!r} is not a UUID"
    return execution


def _copy_until_started(ctx, cp, s3, bucket: str, pipeline: str, rule_arn: str, earlier: set,
                        cap_s: float, tries: int) -> tuple:
    """Copy the staged object onto the watched key until a copy's version starts an execution."""
    copies: set = set()
    runs: list = []
    deadline = time.monotonic() + _remaining(ctx, cap_s)
    for _ in range(tries):
        copies.add(_version_id(s3.copy_object(Bucket=bucket, Key=_WATCHED,
                                              CopySource={"Bucket": bucket, "Key": _STAGED}),
                               earlier | copies))
        runs = _poll_runs(cp, pipeline, rule_arn, copies, 45)
        if runs or time.monotonic() > deadline:
            break
    assert runs, f"none of {len(copies)} CopyObject call(s) started an execution"
    return copies, runs


def _sourced(summary: dict) -> str | None:
    revisions = summary.get("sourceRevisions") or []
    return revisions[0].get("revisionId") if revisions else None


def _event_runs_on(cp, pipeline: str, rule_arn: str, versions: set) -> list:
    return [s for s in _runs(cp, pipeline)
            if s.get("trigger", {}).get("triggerType") == "CloudWatchEvent"
            and s["trigger"].get("triggerDetail") == rule_arn and _sourced(s) in versions]


def _poll_runs(cp, pipeline: str, rule_arn: str, versions: set, budget_s: float) -> list:
    deadline = time.monotonic() + budget_s
    while True:
        found = _event_runs_on(cp, pipeline, rule_arn, versions)
        if found or time.monotonic() > deadline:
            return found
        time.sleep(2)


def _artifact_revisions(cp, pipeline: str, execution_id: str) -> set:
    record = cp.get_pipeline_execution(pipelineName=pipeline,
                                       pipelineExecutionId=execution_id)["pipelineExecution"]
    return {(r["name"], r["revisionId"]) for r in record.get("artifactRevisions", [])}


def _complete_one_part(ctx, s3, bucket: str, body: str) -> dict:
    """A one-part multipart upload onto the watched key, completed; its new version id."""
    upload = s3.create_multipart_upload(Bucket=bucket, Key=_WATCHED)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda u=upload: s3.abort_multipart_upload(Bucket=bucket, Key=_WATCHED, UploadId=u),
        "NoSuchUpload"))
    etag = s3.upload_part(Bucket=bucket, Key=_WATCHED, UploadId=upload, PartNumber=1,
                          Body=body.encode())["ETag"]
    return s3.complete_multipart_upload(
        Bucket=bucket, Key=_WATCHED, UploadId=upload,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})


def _reason_rule(ctx, events, bucket: str, reason: str, target_role: str,
                 pipeline_arn: str) -> str:
    """A rule matching only Object Created events of one write ``reason`` on the watched key."""
    name = ctx.unique_name("sim2real-xsvc-s3mp-")
    pattern = {"source": ["aws.s3"], "detail-type": ["Object Created"],
               "detail": {"bucket": {"name": [bucket]}, "object": {"key": [_WATCHED]},
                          "reason": [reason]}}
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda n=name: events.delete_rule(Name=n),
                             "ResourceNotFoundException"))
    assert arn == f"arn:aws:events:{ctx.region}:{ctx.account}:rule/{name}", (
        f"PutRule returned an ARN of unexpected form for {name!r}")
    added = events.put_targets(Rule=name, Targets=[
        {"Id": "start-pipeline", "Arn": pipeline_arn, "RoleArn": target_role}])
    ctx.on_cleanup(_teardown(lambda n=name: events.remove_targets(Rule=n, Ids=["start-pipeline"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the pipeline: {added!r}"
    return arn


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A CopyObject and a CompleteMultipartUpload onto the watched key each emit an Object Created
    event whose reason one rule matches: that rule starts an execution on the version just made,
    and the rule for the other reason starts none on it.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/create-cloudtrail-S3-source-cfn.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")
    events = ctx.client("events")
    pipeline = ctx.unique_name("sim2real-xsvc-s3mp-")
    pipeline_arn = f"arn:aws:codepipeline:{ctx.region}:{ctx.account}:{pipeline}"

    bucket = ctx.unique_name("sim2real-xsvc-s3mp-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"EventBridgeConfiguration": {}})
    s3.put_object(Bucket=bucket, Key=_WATCHED, Body=b"initial artifact")
    s3.put_object(Bucket=bucket, Key=_STAGED, Body=b"staged artifact to promote")

    target_role = _service_role(ctx, iam, "events.amazonaws.com", [{
        "Effect": "Allow", "Action": "codepipeline:StartPipelineExecution",
        "Resource": pipeline_arn}])
    run_role = _service_role(ctx, iam, "codepipeline.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning",
                   "s3:PutObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])

    _make_pipeline(ctx, cp, {
        "name": pipeline, "roleArn": run_role, "pipelineType": "V2",
        "executionMode": "PARALLEL",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Artifact", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _WATCHED,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Artifact"}]}]},
            {"name": "Hold", "actions": [{
                "name": "Review", "runOrder": 1,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"}}]},
        ],
    })
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline),
                             "PipelineNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _stop_all(cp, pipeline), "PipelineNotFoundException"))
    published = cp.get_pipeline(name=pipeline)["metadata"]["pipelineArn"]
    assert published == pipeline_arn, f"GetPipeline published {published!r} for the pipeline"

    copy_rule = _reason_rule(ctx, events, bucket, "CopyObject", target_role, pipeline_arn)
    upload_rule = _reason_rule(ctx, events, bucket, "CompleteMultipartUpload", target_role,
                               pipeline_arn)

    # A bucket begins sending EventBridge events some minutes after it is enabled, with no state
    # to read, so the copy is repeated until one of its versions starts an execution.
    copies, copied_runs = _copy_until_started(ctx, cp, s3, bucket, pipeline, copy_rule, set(),
                                              _WARM_UP_S, 12)
    copy_execution = _execution_id(copied_runs[0])
    copy_version = _sourced(copied_runs[0])
    assert _artifact_revisions(cp, pipeline, copy_execution) == {("Artifact", copy_version)}, (
        "the copy-started execution recorded other artifact revisions")

    # Delivery can stay intermittent while the bucket's enablement settles, so the completion is
    # repeated, each from a fresh upload, until one of its versions starts an execution.
    assembled: set = set()
    assembled_runs: list = []
    deadline = time.monotonic() + _remaining(ctx, _SETTLE_S)
    for attempt in range(6):
        made = _version_id(_complete_one_part(ctx, s3, bucket, f"artifact assembled {attempt}"),
                           copies | assembled)
        assembled.add(made)
        current = s3.head_object(Bucket=bucket, Key=_WATCHED)["VersionId"]
        assert current == made, "the watched key's current version is not the completed upload's"
        assembled_runs = _poll_runs(cp, pipeline, upload_rule, assembled, 45)
        if assembled_runs or time.monotonic() > deadline:
            break
    assert assembled_runs, (
        f"none of {len(assembled)} completed upload(s) started an execution through the upload rule")
    upload_execution = _execution_id(assembled_runs[0])
    assert upload_execution != copy_execution, (
        "the upload-started execution reused the copy-started execution's id")
    upload_version = _sourced(assembled_runs[0])
    assert _artifact_revisions(cp, pipeline, upload_execution) == {("Artifact", upload_version)}, (
        "the upload-started execution recorded other artifact revisions")

    # The upload rule has now received a delivery made after every copy above.
    crossed = _event_runs_on(cp, pipeline, upload_rule, copies)
    assert crossed == [], (
        f"the CompleteMultipartUpload rule started {len(crossed)} execution(s) on copied versions")

    # A later copy the copy rule delivers bounds its silence on the completed uploads.
    _copy_until_started(ctx, cp, s3, bucket, pipeline, copy_rule, copies | assembled, _SETTLE_S, 6)
    crossed = _event_runs_on(cp, pipeline, copy_rule, assembled)
    assert crossed == [], (
        f"the CopyObject rule started {len(crossed)} execution(s) on completed-upload versions")

    _stop_all(cp, pipeline)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
