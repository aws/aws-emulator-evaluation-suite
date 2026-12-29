"""s3-put-object-event-outside-a-copy-reason-rule-does-not-start-the-pipeline."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-put-object-event-outside-a-copy-reason-rule-does-not-start-the-pipeline"
GROUP = "event-driven-start"
SERVICES = ["codepipeline", "events", "s3"]

_LABEL = "s3-reason-event-filter"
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
    """Versions and markers go first; S3 refuses to delete a versioned bucket holding any."""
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


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutObject onto the watched key starts the pipeline through a rule matching that reason,
    while a sibling rule matching only CopyObject starts nothing until the key is copied.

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

    put_rule = _reason_rule(ctx, events, bucket, "PutObject", target_role, pipeline_arn)
    copy_rule = _reason_rule(ctx, events, bucket, "CopyObject", target_role, pipeline_arn)

    # A bucket begins sending EventBridge events some minutes after it is enabled, with no state
    # to read, so the write is repeated until one of its versions starts an execution.
    writes: set = set()
    put_runs: list = []
    deadline = time.monotonic() + _remaining(ctx, _WARM_UP_S)
    for attempt in range(12):
        writes.add(_version_id(s3.put_object(Bucket=bucket, Key=_WATCHED,
                                             Body=f"artifact write {attempt}".encode()), writes))
        put_runs = _poll_runs(cp, pipeline, put_rule, writes, 45)
        if put_runs or time.monotonic() > deadline:
            break
    assert put_runs, f"none of {len(writes)} PutObject call(s) started an execution"
    put_execution = put_runs[0]["pipelineExecutionId"]
    assert _EXEC_ID.fullmatch(put_execution), f"execution id {put_execution!r} is not a UUID"

    # Delivery can stay intermittent while the bucket's enablement settles, so the copy is
    # repeated until one of its versions starts an execution through the copy rule.
    copies: set = set()
    copy_runs: list = []
    deadline = time.monotonic() + _remaining(ctx, _SETTLE_S)
    for _ in range(6):
        copies.add(_version_id(s3.copy_object(Bucket=bucket, Key=_WATCHED,
                                              CopySource={"Bucket": bucket, "Key": _STAGED}),
                               writes | copies))
        copy_runs = _poll_runs(cp, pipeline, copy_rule, copies, 45)
        if copy_runs or time.monotonic() > deadline:
            break
    assert copy_runs, f"none of {len(copies)} copies started an execution through the copy rule"
    copy_execution = copy_runs[0]["pipelineExecutionId"]
    assert _EXEC_ID.fullmatch(copy_execution), f"execution id {copy_execution!r} is not a UUID"
    assert copy_execution != put_execution, "the copy-started execution reused the put's id"
    record = cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=copy_execution)["pipelineExecution"]
    assert record["trigger"] == {"triggerType": "CloudWatchEvent", "triggerDetail": copy_rule}, (
        f"the copy-started execution reported trigger {record['trigger']!r}")

    # The copy rule has now received a delivery made after every PutObject above.
    stray = _event_runs_on(cp, pipeline, copy_rule, writes)
    assert stray == [], (
        f"the CopyObject rule started {len(stray)} execution(s) on PutObject writes")

    _stop_all(cp, pipeline)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
