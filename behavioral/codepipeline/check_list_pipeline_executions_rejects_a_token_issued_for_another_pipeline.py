"""list-pipeline-executions-rejects-a-token-issued-for-another-pipeline."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pipeline-executions-rejects-a-token-issued-for-another-pipeline"
GROUP = "pagination"
SERVICES = ["codepipeline"]

_TAG = "list-pipeline-executions-foreign-token"
_KEY = "src/bundle.zip"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}
# The refusal quotes the token between a fixed head and tail.
_MSG_HEAD = "The nextToken value '"
_MSG_TAIL = "' is not valid. Specify a valid nextToken value, and then try again."


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "foreign token bundle\n")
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


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} object version(s) were not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cpxt-").lower()[:63]
    kwargs = {"Bucket": bucket}
    # CreateBucket takes no LocationConstraint in us-east-1, the default Region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-cpxt-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning",
                   "s3:GetBucketAcl", "s3:GetBucketLocation", "s3:PutObject"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"),
                             "NoSuchEntity"))
    return arn


def _stop_and_settle(cp, pipeline: str) -> None:
    """Stops every running execution of the pipeline and waits until each one is terminal."""
    summaries = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]
    live = [s["pipelineExecutionId"] for s in summaries if s["status"] == "InProgress"]
    for eid in live:
        cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=eid, abandon=True,
                                   reason="check teardown")
    deadline = time.monotonic() + 25
    for eid in live:
        while True:
            status = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=eid)[
                "pipelineExecution"]["status"]
            if status in _TERMINAL:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"an execution was still {status!r} after its stop request")
            time.sleep(2)


def _create_pipeline(ctx, cp, declaration: dict) -> None:
    # A freshly created role can be refused until IAM propagates it to CodePipeline.
    for attempt in range(8):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": _TAG}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    name = declaration["name"]
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _stop_and_settle(cp, name))


def _declaration(name: str, role_arn: str, bucket: str) -> dict:
    return {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "executionMode": "PARALLEL",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "outputArtifacts": [{"name": "Bundle"}],
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _KEY, "PollForSourceChanges": "false"},
            }]},
            {"name": "Review", "actions": [{
                "name": "Hold",
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"},
            }]},
        ],
    }


def _execution_ids(cp, pipeline: str, want: int) -> list:
    deadline = time.monotonic() + 90
    ids: list = []
    while time.monotonic() < deadline:
        ids = [s["pipelineExecutionId"]
               for s in cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]]
        if len(ids) >= want:
            return ids
        time.sleep(2)
    raise AssertionError(f"expected {want} execution(s) listed, got {len(ids)}")


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A nextToken that ListPipelineExecutions issued for one pipeline is refused for another pipeline
    with InvalidNextTokenException, while it still pages its own pipeline and the other lists unharmed.
    """
    s3, iam, cp = ctx.client("s3"), ctx.client("iam"), ctx.client("codepipeline")
    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_bundle())
    role_arn = _make_role(ctx, iam, bucket)

    issuer = ctx.unique_name("sim2real-cpxt-a-")
    other = ctx.unique_name("sim2real-cpxt-b-")
    _create_pipeline(ctx, cp, _declaration(issuer, role_arn, bucket))
    _create_pipeline(ctx, cp, _declaration(other, role_arn, bucket))
    started = cp.start_pipeline_execution(name=issuer)["pipelineExecutionId"]
    issuer_ids = _execution_ids(cp, issuer, 2)
    other_ids = _execution_ids(cp, other, 1)
    assert started in issuer_ids, f"the started execution is missing from {len(issuer_ids)} listed"

    first = cp.list_pipeline_executions(pipelineName=issuer, maxResults=1)
    token = first.get("nextToken")
    assert len(first["pipelineExecutionSummaries"]) == 1 and token, (
        f"first page held {len(first['pipelineExecutionSummaries'])} item(s), nextToken present={bool(token)}"
    )

    code, message = _refusal(
        lambda: cp.list_pipeline_executions(pipelineName=other, maxResults=1, nextToken=token))
    assert (code == "InvalidNextTokenException" and message.startswith(_MSG_HEAD)
            and message.endswith(_MSG_TAIL)), f"foreign token answered {code!r}: {message[:200]!r}"

    after = [s["pipelineExecutionId"]
             for s in cp.list_pipeline_executions(pipelineName=other)["pipelineExecutionSummaries"]]
    assert after == other_ids, f"the other pipeline now lists {len(after)} execution(s), had {len(other_ids)}"

    second = cp.list_pipeline_executions(pipelineName=issuer, maxResults=1, nextToken=token)
    paged = [s["pipelineExecutionId"] for s in first["pipelineExecutionSummaries"] + second["pipelineExecutionSummaries"]]
    assert sorted(paged) == sorted(issuer_ids) and "nextToken" not in second, (
        f"the issuing pipeline paged {len(paged)} execution(s) of {len(issuer_ids)}, "
        f"last page nextToken present={'nextToken' in second}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
