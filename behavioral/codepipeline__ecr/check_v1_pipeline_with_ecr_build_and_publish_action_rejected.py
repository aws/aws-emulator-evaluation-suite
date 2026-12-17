"""v1-pipeline-with-ecr-build-and-publish-action-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "v1-pipeline-with-ecr-build-and-publish-action-rejected"
GROUP = "action-validation"
SERVICES = ["codepipeline", "ecr"]

_SOURCE_KEY = "bundle/source.zip"
_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _stop_and_delete_pipeline(cp, name: str) -> None:
    """Abandon any running execution of ``name``, then delete the pipeline."""
    try:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for run_ in runs:
        if run_["status"] != "InProgress":
            continue
        try:
            cp.stop_pipeline_execution(
                pipelineName=name, pipelineExecutionId=run_["pipelineExecutionId"],
                abandon=True, reason="teardown",
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "PipelineExecutionNotStoppableException", "DuplicatedStopRequestException",
            ):
                raise
    try:
        cp.delete_pipeline(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PipelineNotFoundException":
            raise


def _source_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Dockerfile", "FROM public.ecr.aws/amazonlinux/amazonlinux\n")
    return buf.getvalue()


def _declaration(name, role_arn, bucket, repo, *, with_build: bool) -> dict:
    stages = [{
        "name": "Fetch",
        "actions": [{
            "name": "Bundle",
            "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
            "configuration": {
                "S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY, "PollForSourceChanges": "false",
            },
            "outputArtifacts": [{"name": "Bundle"}],
        }],
    }]
    if with_build:
        stages.append({
            "name": "Image",
            "actions": [{
                "name": "BuildImage",
                "actionTypeId": {
                    "category": "Build", "owner": "AWS",
                    "provider": "ECRBuildAndPublish", "version": "1",
                },
                "configuration": {"ECRRepositoryName": repo},
                "inputArtifacts": [{"name": "Bundle"}],
            }],
        })
    stages.append({
        "name": "Hold",
        "actions": [{
            "name": "Gate",
            "actionTypeId": {
                "category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1",
            },
        }],
    })
    return {
        "name": name,
        "roleArn": role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "pipelineType": "V1",
        "stages": stages,
    }


def _create(cp, decl: dict, role_arn: str):
    """CreatePipeline, retried only while the new role is not yet assumable."""
    not_assumable = f"CodePipeline is not authorized to perform AssumeRole on role {role_arn}"
    for attempt in range(10):
        try:
            return cp.create_pipeline(pipeline=decl, tags=[{"key": "sim2real", "value": CHECK}])
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidStructureException", not_assumable):
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"role {role_arn!r} never became assumable by CodePipeline")


def _refusal(cp, decl: dict, role_arn: str):
    """The (code, message) CreatePipeline refuses ``decl`` with; an acceptance deletes and raises."""
    try:
        created = _create(cp, decl, role_arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    _stop_and_delete_pipeline(cp, decl["name"])
    raise AssertionError(f"CreatePipeline accepted the declaration: {created['pipeline']!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A V1 pipeline declaring an ECRBuildAndPublish action is refused with
    InvalidActionDeclarationException and not created; the same V1 pipeline without it is accepted.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-ECRBuildAndPublish.html
    """
    cp = ctx.client("codepipeline")
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-ebp-").lower()
    repo = ctx.unique_name("sim2real-xsvc-ebp-").lower()
    role = ctx.unique_name("sim2real-xsvc-ebp-")
    policy = "pipeline-access"
    pipeline = ctx.unique_name("sim2real-xsvc-ebp-")

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_source_zip())

    repo_arn = ecr.create_repository(repositoryName=repo, tags=[_TAG])["repository"]["repositoryArn"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                        "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["ecr:DescribeRepositories", "ecr:DescribeImages"],
             "Resource": repo_arn},
        ],
    }))

    ctx.on_cleanup(lambda: _stop_and_delete_pipeline(cp, pipeline))
    broken = _declaration(pipeline, role_arn, bucket, repo, with_build=True)
    got = _refusal(cp, broken, role_arn)
    assert got == (
        "InvalidActionDeclarationException",
        "ECRBuildAndPublish Action can only be used with V2 pipelines.",
    ), (
        f"a V1 pipeline with an ECRBuildAndPublish action was refused with {got!r}"
    )

    try:
        cp.get_pipeline(name=pipeline)
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError("the refused pipeline is readable through GetPipeline")
    assert absent == (
        "PipelineNotFoundException",
        f"Account '{ctx.account}' does not have a pipeline with name '{pipeline}'",
    ), f"GetPipeline on the refused name gave {absent!r}"

    control = _declaration(pipeline, role_arn, bucket, repo, with_build=False)
    _create(cp, control, role_arn)
    read = cp.get_pipeline(name=pipeline)["pipeline"]
    assert read["pipelineType"] == "V1", f"the accepted pipeline reads as {read['pipelineType']!r}"
    assert [s["name"] for s in read["stages"]] == ["Fetch", "Hold"], (
        f"the accepted pipeline holds stages {[s['name'] for s in read['stages']]!r}"
    )
    assert [a["actionTypeId"]["provider"] for s in read["stages"] for a in s["actions"]] == [
        "S3", "Manual",
    ], f"the accepted pipeline holds actions {read['stages']!r}"

    # The accepted pipeline starts on creation: its source stage fetches the bundle.
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        fetch = cp.get_pipeline_state(name=pipeline)["stageStates"][0]
        status = fetch.get("latestExecution", {}).get("status")
        if status == "Succeeded":
            break
        assert status != "Failed", f"the accepted pipeline's Fetch stage failed: {fetch!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"the Fetch stage never succeeded; last state {fetch!r}")
        time.sleep(2)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
