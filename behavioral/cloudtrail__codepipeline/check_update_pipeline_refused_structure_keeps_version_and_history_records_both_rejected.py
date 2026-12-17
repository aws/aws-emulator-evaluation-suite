"""update-pipeline-refused-structure-keeps-version-and-history-records-both-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipeline-refused-structure-keeps-version-and-history-records-both-rejected"
GROUP = "cross-service"
SERVICES = ["cloudtrail", "codepipeline"]

# Event history typically surfaces a management event within 5-15 minutes.
_HISTORY_BUDGET_S = 1200
# LookupEvents is rate limited to two requests per second per account and Region.
_HISTORY_PAUSE_CAP_S = 30
_SOURCE_KEY = "source/app.zip"
_ONE_STAGE = "Pipeline has only 1 stage(s). There should be a minimum of 2 stages in a pipeline"


def _teardown(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def _undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _undo


def _refusal(fn):
    """The ClientError ``fn`` is refused with; an acceptance raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _empty_bucket(s3, bucket):
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, name):
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("readme.txt", "pipeline source revision\n")
    s3.put_object(Bucket=name, Key=_SOURCE_KEY, Body=buf.getvalue())


def _role(ctx, iam, name, bucket):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                  "s3:GetBucketVersioning", "s3:ListBucket"],
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="pipeline-artifacts",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipeline-artifacts"),
        "NoSuchEntity"))
    return arn


def _declaration(name, role_arn, bucket, note):
    source = {
        "name": "Source",
        "actions": [{
            "name": "Fetch",
            "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
            "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                              "PollForSourceChanges": "false"},
            "outputArtifacts": [{"name": "SourceOut"}],
        }],
    }
    gate = {
        "name": "Gate",
        "actions": [{
            "name": "Review",
            "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                             "version": "1"},
            "configuration": {"CustomData": note},
        }],
    }
    return {
        "name": name, "roleArn": role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [source, gate],
    }


def _create_pipeline(ctx, cp, declaration):
    """Create the pipeline, waiting out the new role becoming assumable by the service."""
    pause = 2
    for attempt in range(10):
        try:
            return cp.create_pipeline(
                pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}]
            )["pipeline"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16)
    raise AssertionError("unreachable")


def _stop_and_delete(cp, name):
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
    for page in pages:
        for execution in page["pipelineExecutionSummaries"]:
            if execution["status"] == "InProgress":
                cp.stop_pipeline_execution(
                    pipelineName=name, pipelineExecutionId=execution["pipelineExecutionId"],
                    abandon=True, reason="teardown")
    cp.delete_pipeline(name=name)


def _history(ct, since, request_ids):
    """UpdatePipeline records in event history, keyed by request id, for ``request_ids``."""
    found = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "UpdatePipeline"}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("requestID") in request_ids:
                found[record["requestID"]] = record
    return found


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A structurally invalid UpdatePipeline is refused and leaves the version at 1, a valid one
    moves it to 2, and event history records the refusal's code and the accepted call.
    """
    cp = ctx.client("codepipeline")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cp-")
    bucket = name.lower()
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    _bucket(ctx, s3, bucket)
    role_arn = _role(ctx, iam, name, bucket)

    created = _create_pipeline(ctx, cp, _declaration(name, role_arn, bucket, "first review"))
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(cp, name), "PipelineNotFoundException"))
    assert created["version"] == 1, f"a new pipeline has version {created['version']!r}, not 1"

    current = cp.get_pipeline(name=name)["pipeline"]
    one_stage = dict(current, stages=current["stages"][:1])
    refused = _refusal(lambda: cp.update_pipeline(pipeline=one_stage))
    got = (refused.response["Error"]["Code"], refused.response["Error"].get("Message", ""))
    assert got == ("InvalidStructureException", _ONE_STAGE), (
        f"a one-stage pipeline update answered {got!r}"
    )
    after_refusal = cp.get_pipeline(name=name)["pipeline"]
    assert after_refusal["version"] == 1, (
        f"the refused update moved the version to {after_refusal['version']!r}"
    )
    assert [s["name"] for s in after_refusal["stages"]] == ["Source", "Gate"], (
        f"the refused update changed the stages to {[s['name'] for s in after_refusal['stages']]!r}"
    )

    edited = _declaration(name, role_arn, bucket, "second review")
    edited["version"] = after_refusal["version"]
    answer = cp.update_pipeline(pipeline=edited)
    updated = answer["pipeline"]
    assert updated["version"] == 2, f"the accepted update answered version {updated['version']!r}"
    read = cp.get_pipeline(name=name)["pipeline"]
    note = read["stages"][1]["actions"][0]["configuration"].get("CustomData")
    assert (read["version"], note) == (2, "second review"), (
        f"after the accepted update the pipeline reads version {read['version']!r}, note {note!r}"
    )

    refused_id = refused.response["ResponseMetadata"]["RequestId"]
    accepted_id = answer["ResponseMetadata"]["RequestId"]
    deadline = time.monotonic() + min(_HISTORY_BUDGET_S, (ctx.time_left() or 900.0) - 90)
    wait = 2
    while True:
        records = _history(ct, since, {refused_id, accepted_id})
        if len(records) == 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history held refused={refused_id in records!r}, "
                f"accepted={accepted_id in records!r} UpdatePipeline records when the wait ran out"
            )
        time.sleep(wait)
        wait = min(wait * 2, _HISTORY_PAUSE_CAP_S)

    bad, good = records[refused_id], records[accepted_id]
    assert (bad["eventSource"], bad.get("errorCode"), bad.get("errorMessage")) == (
        "codepipeline.amazonaws.com", "InvalidStructureException", _ONE_STAGE), (
        f"the refused record reads source {bad['eventSource']!r}, code {bad.get('errorCode')!r}, "
        f"message {bad.get('errorMessage')!r}"
    )
    asked = (good.get("requestParameters") or {}).get("pipeline") or {}
    shown = (good.get("responseElements") or {}).get("pipeline") or {}
    assert (good.get("errorCode"), asked.get("name") == name, shown.get("version")) == (
        None, True, 2), (
        f"the accepted record reads code {good.get('errorCode')!r}, names the pipeline "
        f"{asked.get('name') == name!r}, answers version {shown.get('version')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
