"""list-action-executions-details-carry-type-and-source-variables."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-action-executions-details-carry-type-and-source-variables"
GROUP = "execution-history"
SERVICES = ["codepipeline"]

_SOURCE_KEY = "release/bundle.zip"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("notes.txt", "release candidate for an action history read\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, budget_s: float = 240.0):
    """Poll ``read`` until ``done`` holds, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(budget_s, left - 30 if left else budget_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15)


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for page in pages
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for i in range(0, len(doomed), 500):
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed[i:i + 500]}).get("Errors")
        if errors:
            raise AssertionError(f"could not delete {len(errors)} object version(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _source_bucket(ctx, s3) -> tuple[str, str, bytes]:
    bucket = ctx.unique_name("sim2real-cp-src-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_bucket_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    body = _bundle()
    version_id = s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=body)["VersionId"]
    return bucket, version_id, body


def _service_role(ctx, iam, bucket: str, *extra: dict) -> str:
    name = ctx.unique_name("sim2real-cp-svc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codepipeline.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                "s3:GetBucketVersioning", "s3:GetBucketAcl", "s3:GetBucketLocation",
                "s3:GetObjectTagging", "s3:GetObjectVersionTagging", "s3:ListBucket",
            ],
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
        }, *extra],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
    ))
    return arn


def _create_pipeline(cp, declaration: dict, **extra) -> None:
    """A fresh service role can be refused as unassumable for a few seconds; retry only that."""
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, **extra)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stop_then_delete(ctx, cp, name: str) -> None:
    try:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for run in runs:
        if run["status"] == "InProgress":
            cp.stop_pipeline_execution(
                pipelineName=name, pipelineExecutionId=run["pipelineExecutionId"], abandon=True
            )
    for run in runs:
        _wait(
            ctx,
            lambda rid=run["pipelineExecutionId"]: cp.get_pipeline_execution(
                pipelineName=name, pipelineExecutionId=rid
            )["pipelineExecution"]["status"],
            lambda status: status in _TERMINAL,
            "the execution to stop",
            budget_s=90,
        )
    _teardown(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException")()




@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each ListActionExecutions entry names its action's type, status and times, and the S3 source
    entry carries the bucket, key, version and ETag of the object the execution released.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")

    bucket, version_id, body = _source_bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cp-hist-")
    summary = f"release approved for {name}"
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Bundle",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "BundleOut"}],
                "namespace": "FetchVars",
            }]},
            {"name": "SignOff", "actions": [{
                "name": "Reviewer",
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"},
                "configuration": {"CustomData": "confirm the bundle"},
            }]},
        ],
    }
    _create_pipeline(cp, declaration, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _stop_then_delete(ctx, cp, name))

    runs = _wait(
        ctx,
        lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
        lambda r: len(r) >= 1,
        "the execution pipeline creation starts",
    )
    execution_id = runs[0]["pipelineExecutionId"]

    def _pending_token():
        stage = next(s for s in cp.get_pipeline_state(name=name)["stageStates"]
                     if s["stageName"] == "SignOff")
        latest = (stage.get("actionStates") or [{}])[0].get("latestExecution") or {}
        return latest.get("token") if latest.get("status") == "InProgress" else None

    token = _wait(ctx, _pending_token, bool, "the approval to wait for a reviewer")
    cp.put_approval_result(
        pipelineName=name, stageName="SignOff", actionName="Reviewer",
        result={"summary": summary, "status": "Approved"}, token=token,
    )
    final = _wait(
        ctx,
        lambda: cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=execution_id)[
            "pipelineExecution"]["status"],
        lambda status: status in _TERMINAL,
        "the execution to finish",
    )
    assert final == "Succeeded", f"execution ended {final!r}, expected 'Succeeded'"

    def _history():
        return [
            d
            for page in cp.get_paginator("list_action_executions").paginate(
                pipelineName=name, filter={"pipelineExecutionId": execution_id}
            )
            for d in page["actionExecutionDetails"]
        ]

    details = _wait(
        ctx,
        _history,
        lambda h: {d["actionName"] for d in h if d.get("status") in _TERMINAL}
        >= {"Bundle", "Reviewer"},
        "both actions to be listed in the history with a final status",
        budget_s=90,
    )
    by_action = {d["actionName"]: d for d in details}
    assert sorted(by_action) == ["Bundle", "Reviewer"] and len(details) == 2, (
        f"expected one entry each for Bundle and Reviewer, got {[d['actionName'] for d in details]!r}"
    )
    expected_types = {
        "Bundle": ("Fetch", {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"}),
        "Reviewer": ("SignOff", {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"}),
    }
    for action, (stage, type_id) in expected_types.items():
        d = by_action[action]
        assert d["pipelineExecutionId"] == execution_id, (
            f"{action} entry belongs to another execution: {d['pipelineExecutionId']!r}"
        )
        assert d["stageName"] == stage, f"{action} entry names stage {d['stageName']!r}, not {stage!r}"
        assert d["status"] == "Succeeded", f"{action} entry status is {d['status']!r}"
        assert d["input"]["actionTypeId"] == type_id, (
            f"{action} entry actionTypeId is {d['input']['actionTypeId']!r}, expected {type_id!r}"
        )
        assert d["startTime"] <= d["lastUpdateTime"], (
            f"{action} entry started at {d['startTime']!r}, after its last update "
            f"{d['lastUpdateTime']!r}"
        )

    source = by_action["Bundle"]
    released = {
        "BucketName": bucket,
        "ObjectKey": _SOURCE_KEY,
        "VersionId": version_id,
        "ETag": hashlib.md5(body).hexdigest(),
    }
    assert source["output"]["outputVariables"] == released, (
        f"source output variables were {source['output']['outputVariables']!r}, expected the "
        f"released object's {released!r}"
    )
    assert source["output"]["executionResult"]["externalExecutionId"] == version_id, (
        "source externalExecutionId is "
        f"{source['output']['executionResult']['externalExecutionId']!r}, not the object version"
    )
    produced = source["output"]["outputArtifacts"]
    assert [a["name"] for a in produced] == ["BundleOut"], f"source output artifacts: {produced!r}"
    location = produced[0]["s3location"]
    assert location["bucket"] == bucket, f"artifact written to bucket {location['bucket']!r}"
    stored = s3.get_object(Bucket=bucket, Key=location["key"])["Body"].read()
    assert stored == body, (
        f"the artifact the history names holds {len(stored)} bytes that differ from the "
        f"{len(body)}-byte released object"
    )

    review = by_action["Reviewer"]
    assert review["output"]["executionResult"]["externalExecutionSummary"] == summary, (
        "approval summary in the history is "
        f"{review['output']['executionResult'].get('externalExecutionSummary')!r}, "
        f"expected {summary!r}"
    )
    assert review["input"]["resolvedConfiguration"] == {"CustomData": "confirm the bundle"}, (
        f"approval resolvedConfiguration is {review['input']['resolvedConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
