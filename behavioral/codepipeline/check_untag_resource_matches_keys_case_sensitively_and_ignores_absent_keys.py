"""untag-resource-matches-keys-case-sensitively-and-ignores-absent-keys."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-matches-keys-case-sensitively-and-ignores-absent-keys"
GROUP = "tagging"
SERVICES = ["codepipeline"]

_OBJECT = "release/app.zip"


def _ignore_gone(undo, *codes: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _clear_versions_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        items = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                 for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if items:
            bad = s3.delete_objects(Bucket=bucket, Delete={"Objects": items}).get("Errors", [])
            if bad:
                raise AssertionError(f"DeleteObjects left {len(bad)} version(s): {bad[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _halt_executions(cp, pipeline: str) -> None:
    try:
        runs = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for item in runs:
        if item["status"] in ("InProgress", "Stopping"):
            try:
                cp.stop_pipeline_execution(pipelineName=pipeline,
                                           pipelineExecutionId=item["pipelineExecutionId"],
                                           abandon=True, reason="teardown")
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                         "DuplicatedStopRequestException"):
                    raise


def _tag_map(cp, arn: str) -> dict:
    out = {}
    for page in cp.get_paginator("list_tags_for_resource").paginate(resourceArn=arn):
        for tag in page["tags"]:
            out[tag["key"]] = tag["value"]
    return out


def _tags_become(ctx, cp, arn: str, want: dict, budget_s: float = 60.0) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    while True:
        seen = _tag_map(cp, arn)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1)


def _body_members(resp: dict) -> list:
    return sorted(k for k in resp if k != "ResponseMetadata")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource answers with an empty body, removes exactly the keys it names matched case
    sensitively, and treats a key the pipeline does not carry as a no-op.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")

    bucket = ctx.unique_name("sim2real-cput-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_ignore_gone(lambda: _clear_versions_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("version.txt", "1\n")
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=blob.getvalue())

    role = ctx.unique_name("sim2real-cput-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_gone(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="artifacts", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning", "s3:PutObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}))

    pipeline = ctx.unique_name("sim2real-cput-pipe-")[:100]
    decl = {
        "name": pipeline, "roleArn": role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Object",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _OBJECT,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "App"}]}]},
            {"name": "Gate", "actions": [{
                "name": "SignOff",
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"}}]},
        ],
    }
    initial = {"sim2real": CHECK, "team": "alpha", "env": "dev", "Tier": "gold"}
    pause = 2.0
    for attempt in range(10):
        try:
            created = cp.create_pipeline(pipeline=decl,
                                         tags=[{"key": k, "value": v} for k, v in initial.items()])
            break
        except ClientError as exc:
            # a just-created role is refused until IAM propagates it
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_ignore_gone(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _halt_executions(cp, pipeline))
    assert created["pipeline"]["name"] == pipeline, "CreatePipeline echoed a different name"

    arn = f"arn:aws:codepipeline:{ctx.region}:{ctx.account}:{pipeline}"
    seen = _tags_become(ctx, cp, arn, initial)
    assert seen == initial, f"tags after create were {seen!r}, expected {initial!r}"

    resp = cp.untag_resource(resourceArn=arn, tagKeys=["env"])
    assert _body_members(resp) == [], f"UntagResource answered with members {_body_members(resp)!r}"
    after_env = {"sim2real": CHECK, "team": "alpha", "Tier": "gold"}
    seen = _tags_become(ctx, cp, arn, after_env)
    assert seen == after_env, f"after removing 'env' the tags were {seen!r}, expected {after_env!r}"

    # 'tier' differs from 'Tier' only by case, and 'env' is already gone: neither removes anything.
    resp = cp.untag_resource(resourceArn=arn, tagKeys=["tier", "env"])
    assert _body_members(resp) == [], f"a no-op UntagResource answered with {_body_members(resp)!r}"
    seen = _tags_become(ctx, cp, arn, after_env)
    assert seen == after_env, f"untagging absent keys changed the tags to {seen!r}"

    resp = cp.untag_resource(resourceArn=arn, tagKeys=["Tier", "team"])
    assert _body_members(resp) == [], f"UntagResource answered with members {_body_members(resp)!r}"
    remaining = {"sim2real": CHECK}
    seen = _tags_become(ctx, cp, arn, remaining)
    assert seen == remaining, f"after removing 'Tier' and 'team' the tags were {seen!r}"

    listed = cp.get_pipeline(name=pipeline)["metadata"]["pipelineArn"]
    assert listed == arn, "the pipeline's own ARN differs from the one the tags were read on"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
