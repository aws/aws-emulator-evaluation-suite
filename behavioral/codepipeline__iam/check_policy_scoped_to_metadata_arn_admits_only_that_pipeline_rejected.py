"""policy-scoped-to-metadata-arn-admits-only-that-pipeline-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-scoped-to-metadata-arn-admits-only-that-pipeline-rejected"
GROUP = "access-control"
SERVICES = ["codepipeline", "iam"]

_KEY = "bundle/source.zip"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-cpmeta-")[:63].lower()
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("readme.txt", "release input\n")
    s3.put_object(Bucket=name, Key=_KEY, Body=blob.getvalue())
    return name


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _role(ctx, iam, prefix: str, principal: dict, policy: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
    return name, arn


def _stop_and_delete(cp, name: str) -> None:
    """Abandon running executions, wait until none runs, then delete the pipeline."""
    def running():
        return [e["pipelineExecutionId"]
                for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
                for e in page["pipelineExecutionSummaries"]
                if e["status"] in ("InProgress", "Stopping")]

    for exec_id in running():
        try:
            cp.stop_pipeline_execution(pipelineName=name, pipelineExecutionId=exec_id,
                                       abandon=True, reason="teardown")
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                     "DuplicatedStopRequestException"):
                raise
    deadline = time.monotonic() + 40
    while running():
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline {name} still has running executions after 40 s")
        time.sleep(2)
    cp.delete_pipeline(name=name)


def _pipeline(ctx, cp, role_arn: str, bucket: str, label: str) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:100]
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Bundle"}],
            }]},
            {"name": "Review", "actions": [{
                "name": "Signoff",
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"},
            }]},
        ],
    }
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            # A freshly created service role is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(cp, name), "PipelineNotFoundException"))
    return name


def _until_permitted(fn):
    """Retry ``fn`` while IAM has not yet propagated a just-written policy."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _session_client(ctx, sts, role_arn: str, session: str):
    """A CodePipeline client signing as a fresh session of ``role_arn``."""
    creds = _until_permitted(lambda: sts.assume_role(RoleArn=role_arn,
                                                     RoleSessionName=session))["Credentials"]
    return ctx.client("codepipeline", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """The pipelineArn in GetPipeline's metadata is the resource an IAM policy names: a role allowed
    GetPipeline on that ARN reads that pipeline and is denied a sibling a twin role naming it reads.
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/permissions-reference.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")
    sts = ctx.client("sts")

    bucket = _bucket(ctx, s3)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    _, service_role = _role(
        ctx, iam, "sim2real-xsvc-cpsvc-", {"Service": "codepipeline.amazonaws.com"},
        {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                           "s3:GetBucketVersioning", "s3:GetBucketLocation"],
             "Resource": [bucket_arn, f"{bucket_arn}/*"]}]})
    first = _pipeline(ctx, cp, service_role, bucket, "cpmeta-a")
    second = _pipeline(ctx, cp, service_role, bucket, "cpmeta-b")

    read = cp.get_pipeline(name=first)
    meta = read["metadata"]
    assert {"pipelineArn", "created", "updated"} <= set(meta), (
        f"GetPipeline metadata carried keys {sorted(meta)!r}")
    first_arn = f"arn:aws:codepipeline:{ctx.region}:{ctx.account}:{first}"
    assert meta["pipelineArn"] == first_arn, (
        f"metadata pipelineArn has shape {meta['pipelineArn'].split(':')[:3]!r}, not this pipeline")
    assert meta["created"] <= meta["updated"], (
        f"metadata created {meta['created']!r} is later than updated {meta['updated']!r}")
    assert "metadata" not in read["pipeline"] and "pipelineArn" not in read["pipeline"], (
        f"the declaration itself carried metadata keys: {sorted(read['pipeline'])!r}")
    second_arn = cp.get_pipeline(name=second)["metadata"]["pipelineArn"]

    def _scoped(arns: list) -> dict:
        return {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "codepipeline:GetPipeline", "Resource": arns}]}

    root = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    _, reader_arn = _role(ctx, iam, "sim2real-xsvc-cpread-", root, _scoped([meta["pipelineArn"]]))
    _, twin_arn = _role(ctx, iam, "sim2real-xsvc-cpboth-", root,
                        _scoped([meta["pipelineArn"], second_arn]))
    session = ctx.unique_name("sim2real-cpread-")[:64]
    scoped = _session_client(ctx, sts, reader_arn, session)
    twin = _session_client(ctx, sts, twin_arn, ctx.unique_name("sim2real-cpboth-")[:64])

    allowed = _until_permitted(lambda: scoped.get_pipeline(name=first))
    assert allowed["metadata"]["pipelineArn"] == first_arn, (
        "the scoped role read a pipeline whose ARN is not the one its policy names")
    assert allowed["pipeline"]["name"] == first, (
        f"the scoped role read pipeline {allowed['pipeline']['name']!r}")

    code, message = _refusal(lambda: scoped.get_pipeline(name=second))
    assert code == "AccessDeniedException", f"reading the pipeline outside the policy gave {code!r}"
    assert message.startswith("User: arn:aws:sts::") and message.endswith(
        " because no identity-based policy allows the codepipeline:GetPipeline action") and (
        " is not authorized to perform: codepipeline:GetPipeline on resource: " in message), (
        f"reading the pipeline outside the policy was refused with {message!r}")
    assert cp.get_pipeline(name=second)["pipeline"]["version"] == 1, (
        "the refused read changed the sibling pipeline")

    # The identical read succeeds for a role whose policy also names the sibling's metadata ARN.
    widened = _until_permitted(lambda: twin.get_pipeline(name=second))
    assert widened["metadata"]["pipelineArn"] == second_arn, (
        "the role naming the sibling's metadata ARN read a different pipeline")
    assert widened["pipeline"]["name"] == second, (
        f"the role naming the sibling read pipeline {widened['pipeline']['name']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
