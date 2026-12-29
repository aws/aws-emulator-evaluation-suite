"""start-execution-variable-name-with-a-dot-rejected-on-a-live-pipeline."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-variable-name-with-a-dot-rejected-on-a-live-pipeline"
GROUP = "pipeline-variables"
SERVICES = ["codepipeline"]

_KEY = "bundle/input.zip"
_VAR = "deploy@zone-1_a"
_DOTTED = "deploy.zone-1_a"
_EXEC_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _source_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cpvar-").lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "variable naming input\n")
    s3.put_object(Bucket=bucket, Key=_KEY, Body=buf.getvalue())
    return bucket


def _pipeline_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-cpvar-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                       "s3:GetBucketVersioning", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="artifacts", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="artifacts"), "NoSuchEntity"))
    return arn


def _create_pipeline(ctx, cp, name: str, role_arn: str, bucket: str) -> None:
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "pipelineType": "V2",
        "executionMode": "PARALLEL",
        "variables": [{"name": _VAR, "defaultValue": "blue"}],
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Object",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Fetched"}],
            }]},
            {"name": "Hold", "actions": [{
                "name": "SignOff",
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"},
                "configuration": {"CustomData": "target=#{variables." + _VAR + "}"},
            }]},
        ],
    }
    deadline = time.monotonic() + 120
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            return
        except ClientError as exc:
            # A new role is refused until CodePipeline can assume it.
            if (exc.response["Error"]["Code"] != "InvalidStructureException"
                    or "AssumeRole" not in exc.response["Error"]["Message"]
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2 * (attempt + 1), 10))


def _stop_running(cp, name: str) -> None:
    """Abandon every execution of ``name`` still in progress, then delete the pipeline."""
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for summary in page["pipelineExecutionSummaries"]:
            if summary["status"] == "InProgress":
                cp.stop_pipeline_execution(
                    pipelineName=name, pipelineExecutionId=summary["pipelineExecutionId"],
                    abandon=True, reason="check finished")
    cp.delete_pipeline(name=name)


def _started_by_request(cp, name: str) -> set[str]:
    ids = set()
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for summary in page["pipelineExecutionSummaries"]:
            if summary.get("trigger", {}).get("triggerType") == "StartPipelineExecution":
                ids.add(summary["pipelineExecutionId"])
    return ids


def _read_execution(cp, name: str, execution_id: str) -> dict:
    """GetPipelineExecution, retried while a just-started execution is not yet readable."""
    for attempt in range(10):
        try:
            return cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=execution_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PipelineExecutionNotFoundException" or attempt == 9:
                raise
            time.sleep(min(1 + attempt, 2))
    raise AssertionError("unreachable")


def _hold_input(cp, name: str, execution_id: str, budget_s: float) -> dict:
    """The input of the approval action once it runs in ``execution_id``."""
    deadline = time.monotonic() + budget_s
    while True:
        details = cp.list_action_executions(
            pipelineName=name, filter={"pipelineExecutionId": execution_id}
        )["actionExecutionDetails"]
        hold = [d for d in details if d["stageName"] == "Hold"]
        if hold:
            return hold[0]["input"]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the approval action never ran in the started execution within {budget_s:.0f}s; "
                f"saw stages {sorted({d['stageName'] for d in details})!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A run variable named with a dot is refused by its name pattern on a live pipeline and starts
    nothing, while its neighbour using @, - and _ runs and resolves into the approval's config.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_PipelineVariable.html
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/reference-variables.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _source_bucket(ctx, s3)
    role_arn = _pipeline_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cpvar-")
    _create_pipeline(ctx, cp, name, role_arn, bucket)
    ctx.on_cleanup(_teardown(lambda n=name: _stop_running(cp, n), "PipelineNotFoundException"))

    got = _refusal(lambda: cp.start_pipeline_execution(
        name=name, variables=[{"name": _DOTTED, "value": "green"}]))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'variables.1.member.name' failed to satisfy "
        r"constraint: Member must satisfy regular expression pattern: [A-Za-z0-9@\-_]+",
    ), f"a dotted variable name gave {got!r}"

    started = cp.start_pipeline_execution(name=name, variables=[{"name": _VAR, "value": "green"}])
    execution_id = started["pipelineExecutionId"]
    assert _EXEC_ID.fullmatch(execution_id), f"execution id {execution_id!r} is not an id"

    execution = _read_execution(cp, name, execution_id)
    resolved = execution["pipelineExecution"].get("variables")
    assert resolved == [{"name": _VAR, "resolvedValue": "green"}], (
        f"the started execution resolved its variables to {resolved!r}")

    left = ctx.time_left()
    left = 600.0 if left is None else left
    hold = _hold_input(cp, name, execution_id, max(30.0, min(300.0, left - 90)))
    custom = hold.get("resolvedConfiguration", {}).get("CustomData")
    assert custom == "target=green", (
        f"the approval's resolved CustomData was {custom!r}, expected the run value 'target=green'")
    declared = hold.get("configuration", {}).get("CustomData")
    assert declared == "target=#{variables." + _VAR + "}", (
        f"the approval's declared CustomData was {declared!r}")

    deadline = time.monotonic() + 60
    by_request = _started_by_request(cp, name)
    while execution_id not in by_request and time.monotonic() < deadline:
        time.sleep(2)
        by_request = _started_by_request(cp, name)
    assert by_request == {execution_id}, (
        f"{len(by_request)} execution(s) were started by request, expected only the accepted one; "
        f"the refused request started {len(by_request - {execution_id})}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
