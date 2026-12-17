"""s3-put-object-event-starts-the-pipeline-on-the-written-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-put-object-event-starts-the-pipeline-on-the-written-version"
GROUP = "event-driven-source"
SERVICES = ["codepipeline", "events", "s3"]

_BUDGET_S = 900
_TAG = [{"Key": "sim2real", "Value": "cp-s3-put-event"}]
_KEY = "release/bundle.zip"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop(s3, bucket: str) -> None:
    """A versioned bucket is deleted only once every version and marker is gone."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects refused {len(errors)} version(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    kw = {"Bucket": name}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAG})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _role(ctx, iam, service: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-cpev-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _create_pipeline(cp, declaration: dict, budget_s: float) -> None:
    """CreatePipeline refuses a role it cannot assume yet; IAM has no readiness signal to poll."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": "1"}])
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]
                    or time.monotonic() > deadline):
                raise
            time.sleep(min(2 * 1.5 ** attempt, 15))
    raise AssertionError("the pipeline role never became assumable within 10 attempts")


def _halt_executions(cp, name: str) -> None:
    """Abandon every execution held in progress, then wait until none is."""
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
    for page in pages:
        for ex in page["pipelineExecutionSummaries"]:
            if ex["status"] == "InProgress":
                cp.stop_pipeline_execution(pipelineName=name,
                                           pipelineExecutionId=ex["pipelineExecutionId"],
                                           abandon=True, reason="check finished")
    deadline = time.monotonic() + 60
    while True:
        busy = [ex["pipelineExecutionId"]
                for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
                for ex in page["pipelineExecutionSummaries"]
                if ex["status"] in ("InProgress", "Stopping")]
        if not busy or time.monotonic() > deadline:
            break
        time.sleep(2)
    if busy:
        raise AssertionError(f"{len(busy)} execution(s) still running after the stop requests")


def _executions(cp, name: str) -> list:
    return [ex for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
            for ex in page["pipelineExecutionSummaries"]]


def _revision(ex: dict) -> str | None:
    revs = ex.get("sourceRevisions") or []
    return revs[0].get("revisionId") if revs else None


def _left(ctx, want: float) -> float:
    left = ctx.time_left()
    return min(want, left - 90) if left else want


def _event_started(cp, name: str, known: set) -> list:
    return [ex for ex in _executions(cp, name)
            if ex.get("trigger", {}).get("triggerType") == "CloudWatchEvent"
            and ex["pipelineExecutionId"] not in known and _revision(ex)]


def _poll(fn, budget_s: float):
    """``fn()``'s first truthy answer within ``budget_s``, else None."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        got = fn()
        if got or time.monotonic() > deadline:
            return got
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _warm_up(ctx, s3, cp, name: str, bucket: str) -> None:
    """S3 starts sending a bucket's events about five minutes after EventBridge is enabled, with
    no state to read; rewrite the key until one write starts an execution."""
    deadline = time.monotonic() + _left(ctx, _BUDGET_S)
    for attempt in range(10):
        s3.put_object(Bucket=bucket, Key=_KEY, Body=f"warm-up {attempt}".encode())
        if _poll(lambda: _event_started(cp, name, set()), 50):
            return
        if time.monotonic() > deadline:
            break
    raise AssertionError("no write to the event-enabled source bucket started an execution")


def _await_creation_run(ctx, cp, name: str, version: str) -> dict:
    found = _poll(lambda: [ex for ex in _executions(cp, name)
                           if ex.get("trigger", {}).get("triggerType") == "CreatePipeline"
                           and _revision(ex) == version], _left(ctx, 300))
    assert found, f"no CreatePipeline execution sourced the first version: {_executions(cp, name)!r}"
    return found[0]


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutObject on an event-enabled source bucket reaches an EventBridge rule whose target
    starts the pipeline, and that execution sources exactly the object version just written.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/create-S3-source-events-cfn.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")
    events = ctx.client("events")
    pipeline = ctx.unique_name("sim2real-xsvc-cpev-")

    source = _bucket(ctx, s3, "sim2real-xsvc-cpev-src-")
    s3.put_bucket_notification_configuration(
        Bucket=source, NotificationConfiguration={"EventBridgeConfiguration": {}})
    first = s3.put_object(Bucket=source, Key=_KEY, Body=b"first build input")["VersionId"]
    store = _bucket(ctx, s3, "sim2real-xsvc-cpev-art-")
    pipeline_arn = f"arn:aws:codepipeline:{ctx.region}:{ctx.account}:{pipeline}"
    pipeline_role = _role(ctx, iam, "codepipeline.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning",
                   "s3:PutObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{b}" for b in (source, store)]
                    + [f"arn:aws:s3:::{b}/*" for b in (source, store)]}])
    rule_role = _role(ctx, iam, "events.amazonaws.com", [{
        "Effect": "Allow", "Action": "codepipeline:StartPipelineExecution",
        "Resource": pipeline_arn}])

    declaration = {
        "name": pipeline, "roleArn": pipeline_role, "pipelineType": "V2",
        "executionMode": "PARALLEL",
        "artifactStore": {"type": "S3", "location": store},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": source, "S3ObjectKey": _KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Bundle"}]}]},
            {"name": "Gate", "actions": [{
                "name": "Hold", "runOrder": 1,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"}}]},
        ],
    }
    _create_pipeline(cp, declaration, 120)
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _halt_executions(cp, pipeline), "PipelineNotFoundException"))
    published = cp.get_pipeline(name=pipeline)["metadata"]["pipelineArn"]
    assert published == pipeline_arn, f"GetPipeline published ARN {published!r}, not the expected form"

    initial = _await_creation_run(ctx, cp, pipeline, first)

    rule = ctx.unique_name("sim2real-xsvc-cpev-")
    pattern = {"source": ["aws.s3"], "detail-type": ["Object Created"],
               "detail": {"bucket": {"name": [source]}, "object": {"key": [_KEY]}}}
    events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED", Tags=[
        {"Key": "sim2real", "Value": "cp-s3-put-event"}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    put = events.put_targets(Rule=rule, Targets=[
        {"Id": "pipeline", "Arn": pipeline_arn, "RoleArn": rule_role}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["pipeline"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the pipeline: {put['FailedEntries']!r}"

    _warm_up(ctx, s3, cp, pipeline, source)

    known = {ex["pipelineExecutionId"] for ex in _executions(cp, pipeline)}
    second = s3.put_object(Bucket=source, Key=_KEY, Body=b"second build input")["VersionId"]
    assert second != first, "two writes of the key returned the same version id"

    fresh = _poll(lambda: [ex for ex in _event_started(cp, pipeline, known)
                           if _revision(ex) == second], _left(ctx, 300))
    assert fresh, (
        "no new event-started execution sourced the written version; new ones carried "
        f"{[_revision(ex) == second for ex in _event_started(cp, pipeline, known)]!r}")
    started = fresh[0]
    assert started["pipelineExecutionId"] != initial["pipelineExecutionId"], (
        "the event-started execution reused the creation execution's id")
    detail = started["trigger"].get("triggerDetail", "")
    assert rule in detail, (
        f"the execution's trigger detail does not name the rule that started it: {detail!r}")

    record = cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=started["pipelineExecutionId"])
    revisions = {(r["name"], r["revisionId"])
                 for r in record["pipelineExecution"].get("artifactRevisions", [])}
    assert revisions == {("Bundle", second)}, (
        f"the execution's artifact revisions were {revisions!r}, not the written version")

    _halt_executions(cp, pipeline)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
