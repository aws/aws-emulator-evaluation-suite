"""tag-resource-policy-scoped-to-another-pipeline-denied."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-policy-scoped-to-another-pipeline-denied"
GROUP = "authorization"
SERVICES = ["codepipeline"]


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
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _stop_and_delete_pipeline(cp, name: str) -> None:
    try:
        summaries = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for summary in summaries:
        if summary["status"] == "InProgress":
            try:
                cp.stop_pipeline_execution(pipelineName=name, abandon=True,
                                           pipelineExecutionId=summary["pipelineExecutionId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                         "DuplicatedStopRequestException"):
                    raise
    cp.delete_pipeline(name=name)


def _role(ctx, iam, prefix: str, trust: dict, statements: list) -> tuple[str, str]:
    role = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="tagging",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return role, arn


def _as_role(ctx, role_arn: str, session: str, probe, attempts: int = 10):
    """A codepipeline client signed as ``role_arn``, returned once ``probe(client)`` is allowed.

    IAM propagation has no condition to poll, so the first use is retried with backoff.
    """
    sts = ctx.client("sts")
    delay = 2.0
    for attempt in range(attempts):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            client = ctx.client("codepipeline", creds={
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"],
            })
            probe(client)
            return client
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException") \
                    or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tag_map(cp, arn: str) -> dict:
    return {t["key"]: t["value"] for page in cp.get_paginator("list_tags_for_resource").paginate(
        resourceArn=arn) for t in page["tags"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A TagResource allow scoped to another pipeline's ARN does not reach this pipeline and the
    tag is not written; the same call under an allow whose Resource is "*" tags it.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/permissions-reference.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cp-tagauth-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("content.txt", "tagging authorization\n")
    s3.put_object(Bucket=bucket, Key="tagged.zip", Body=archive.getvalue())

    service_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    _, service_role = _role(ctx, iam, "sim2real-cp-tagauth-svc-", service_trust, [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
    ])

    name = ctx.unique_name("sim2real-cp-tagauth-")
    other = ctx.unique_name("sim2real-cp-tagauth-other-")
    pipeline_arn = f"arn:aws:codepipeline:{ctx.region}:{ctx.account}:{name}"
    other_arn = f"arn:aws:codepipeline:{ctx.region}:{ctx.account}:{other}"
    pipeline = {
        "name": name, "roleArn": service_role, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Object", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "tagged.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Obj"}],
            }]},
            {"name": "Hold", "actions": [{
                "name": "Approve", "runOrder": 1,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"},
            }]},
        ],
    }
    delay = 2.0
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=pipeline, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete_pipeline(cp, name), "PipelineNotFoundException"))
    listed_arn = cp.get_pipeline(name=name)["metadata"]["pipelineArn"]
    assert listed_arn == pipeline_arn, f"the pipeline ARN has the form {listed_arn!r}, not region:account:name"

    caller_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "sts:AssumeRole"}]}
    readable = {"Effect": "Allow", "Action": "codepipeline:GetPipeline", "Resource": pipeline_arn}
    scoped_role, scoped_arn = _role(ctx, iam, "sim2real-cp-tagauth-scoped-", caller_trust, [
        readable, {"Effect": "Allow", "Action": "codepipeline:TagResource", "Resource": other_arn}])
    _, wildcard_arn = _role(ctx, iam, "sim2real-cp-tagauth-any-", caller_trust, [
        readable, {"Effect": "Allow", "Action": "codepipeline:TagResource", "Resource": "*"}])

    # The policy's GetPipeline grant is usable before the TagResource grant beside it is graded.
    session = "tagger"
    scoped = _as_role(ctx, scoped_arn, session, lambda c: c.get_pipeline(name=name))
    wildcard = _as_role(ctx, wildcard_arn, session, lambda c: c.get_pipeline(name=name))
    label = [{"key": "stage-owner", "value": "release"}]

    got = _refusal(lambda: scoped.tag_resource(resourceArn=pipeline_arn, tags=label))
    expected = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{scoped_role}/{session} is not authorized to "
        f"perform: codepipeline:TagResource on resource: {pipeline_arn} because no identity-based "
        f"policy allows the codepipeline:TagResource action",
    )
    assert got == expected, f"tagging under an allow for another pipeline answered {got!r}"
    after_denial = _tag_map(cp, pipeline_arn)
    assert "stage-owner" not in after_denial, f"the refused tag was written: {after_denial!r}"

    delay = 2.0
    for attempt in range(10):
        try:
            wildcard.tag_resource(resourceArn=pipeline_arn, tags=label)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    deadline = time.monotonic() + 60
    tags_now = _tag_map(cp, pipeline_arn)
    while tags_now.get("stage-owner") != "release" and time.monotonic() < deadline:
        time.sleep(2)
        tags_now = _tag_map(cp, pipeline_arn)
    assert tags_now.get("stage-owner") == "release", (
        f"after tagging under a Resource \"*\" allow the pipeline carries {tags_now!r}"
    )
    assert tags_now.get("sim2real") == CHECK, f"the creation tag was lost: {tags_now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
