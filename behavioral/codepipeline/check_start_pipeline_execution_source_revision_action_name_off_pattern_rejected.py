"""start-pipeline-execution-source-revision-action-name-off-pattern-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-pipeline-execution-source-revision-action-name-off-pattern-rejected"
GROUP = "execution-start"
SERVICES = ["codepipeline"]

# Action names allow '.', '@', '-' and '_'; a space is outside the pattern.
_SOURCE_ACTION = "Pull.v1@src"
_BAD_ACTION = "Pull v1@src"
_KEY = "input/source.zip"
# Pipeline execution ids are lowercase hexadecimal UUIDs.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {result!r}")


def _zip_bytes(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return buf.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _own_role(ctx, iam, prefix: str, principal: str, statements: list) -> str:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="scoped",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="scoped"),
                             "NoSuchEntity"))
    return arn


def _retire_pipeline(cp, name: str) -> None:
    """Abandon every running execution, then delete the pipeline."""
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for summary in page["pipelineExecutionSummaries"]:
            if summary["status"] == "InProgress":
                cp.stop_pipeline_execution(pipelineName=name, abandon=True,
                                           pipelineExecutionId=summary["pipelineExecutionId"],
                                           reason="check finished")
    cp.delete_pipeline(name=name)


def _retry_on(codes: tuple, fn, attempts: int = 8):
    """``fn()``, retried with backoff while IAM has not yet made a new role assumable."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60.0)))


def _all_run_ids(cp, name: str) -> set:
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
    return {s["pipelineExecutionId"] for page in pages for s in page["pipelineExecutionSummaries"]}


def _run_ids(ctx, cp, name: str, beyond: set) -> set:
    """Every execution id of ``name`` once the listing holds one outside ``beyond``."""
    deadline = _deadline(ctx, 120.0)
    while True:
        ids = _all_run_ids(cp, name)
        if ids - beyond:
            return ids
        assert time.monotonic() < deadline, f"no run beyond the {len(beyond)} known appeared"
        time.sleep(2)


def _await_approval(ctx, cp, name: str, execution_id: str) -> None:
    """Wait until the run ``execution_id`` holds at the manual approval."""
    deadline = _deadline(ctx, 180.0)
    while True:
        try:
            held = cp.list_action_executions(pipelineName=name, filter={
                "pipelineExecutionId": execution_id})["actionExecutionDetails"]
        except ClientError as exc:
            # A newly listed run can be unknown to the action listing for a few seconds.
            if exc.response["Error"]["Code"] != "PipelineExecutionNotFoundException":
                raise
            held = []
        if any(d["actionName"] == "SignOff" and d["status"] == "InProgress" for d in held):
            return
        assert time.monotonic() < deadline, f"run {execution_id} never reached the approval"
        time.sleep(2)


def _revision_of(ctx, cp, name: str, execution_id: str) -> str:
    """The source revision a run fetched, once its artifact revisions are published."""
    deadline = _deadline(ctx, 180.0)
    while True:
        run = cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=execution_id)[
            "pipelineExecution"]
        revisions = run.get("artifactRevisions", [])
        if revisions:
            assert len(revisions) == 1, f"the run lists {len(revisions)} artifact revisions"
            return revisions[0].get("revisionId", "")
        assert run["status"] == "InProgress", f"the run ended {run['status']!r} before fetching"
        assert time.monotonic() < deadline, "the run never published its source revision"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartPipelineExecution refuses a sourceRevisions actionName with a space with
    ValidationException and starts no run; the source action's own name, which holds '.', '@'
    and '-', is accepted and its run fetches the older object version it names.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")

    bucket = ctx.unique_name("sim2real-cpsrc-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    older = s3.put_object(Bucket=bucket, Key=_KEY,
                          Body=_zip_bytes("readme.txt", "first input\n"))["VersionId"]
    newer = s3.put_object(Bucket=bucket, Key=_KEY,
                          Body=_zip_bytes("readme.txt", "second input\n"))["VersionId"]
    assert older and newer and older != newer, "the versioned bucket did not mint two versions"

    pipe_role = _own_role(ctx, iam, "sim2real-cpsrc-pl-", "codepipeline.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation",
                                       "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])

    pipeline = ctx.unique_name("sim2real-cpsrc-")[:100]
    declaration = {
        "name": pipeline, "roleArn": pipe_role, "pipelineType": "V2", "executionMode": "PARALLEL",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": _SOURCE_ACTION, "actionTypeId": {"category": "Source", "owner": "AWS",
                                                        "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Fetched"}]}]},
            {"name": "Hold", "actions": [{
                "name": "SignOff", "actionTypeId": {"category": "Approval", "owner": "AWS",
                                                    "provider": "Manual", "version": "1"}}]},
        ],
    }
    _retry_on(("InvalidStructureException",), lambda: cp.create_pipeline(
        pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}]))
    ctx.on_cleanup(_teardown(lambda: _retire_pipeline(cp, pipeline), "PipelineNotFoundException"))

    # Creating the pipeline starts its first run, which then waits at the approval.
    first = _run_ids(ctx, cp, pipeline, set())
    assert len(first) == 1, f"the new pipeline started {len(first)} runs, expected one"
    assert all(_UUID.fullmatch(i) for i in first), f"the first run's id is not a UUID: {first!r}"
    _await_approval(ctx, cp, pipeline, next(iter(first)))

    def override(action: str) -> list:
        return [{"actionName": action, "revisionType": "S3_OBJECT_VERSION_ID",
                 "revisionValue": older}]

    got = _refusal(lambda: cp.start_pipeline_execution(name=pipeline,
                                                       sourceRevisions=override(_BAD_ACTION)))
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'sourceRevisions.1.member.actionName' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [A-Za-z0-9.@\\-_]+")), (
        f"an override naming an action with a space was refused with {got!r}")
    assert _all_run_ids(cp, pipeline) == first, "the refused start left a run in the listing"

    new_id = cp.start_pipeline_execution(
        name=pipeline, sourceRevisions=override(_SOURCE_ACTION))["pipelineExecutionId"]
    assert _UUID.fullmatch(new_id), f"the accepted start returned id {new_id!r}, not a UUID"
    assert new_id not in first, "the accepted start returned the id of the pipeline's first run"

    # A run the refused start began would have been listed before the accepted run held.
    _await_approval(ctx, cp, pipeline, new_id)
    ids = _all_run_ids(cp, pipeline)
    assert ids == first | {new_id}, (
        f"the pipeline holds {len(ids)} runs, expected its first run and the one accepted start")

    pinned = _revision_of(ctx, cp, pipeline, new_id)
    assert pinned == older, "the overridden run did not fetch the object version it named"
    latest = _revision_of(ctx, cp, pipeline, next(iter(first)))
    assert latest == newer, "the pipeline's first run did not fetch the latest object version"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
