"""list-pipelines-forged-next-token-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pipelines-forged-next-token-rejected"
GROUP = "validation"
SERVICES = ["codepipeline"]

_TAG = {"key": "sim2real", "value": CHECK}
_SOURCE_KEY = "input.zip"
#: A token ListPipelines never issued.
_FORGED = "sim2real-never-issued-token"
#: ListPipelines' refusal of a token it did not issue.
_INVALID_TOKEN = (
    "InvalidNextTokenException",
    f"The next token '{_FORGED}' is not valid.",
)
#: A new role reaches CodePipeline within seconds to a minute; the bound only stops the retry.
_ASSUME_ATTEMPTS = 10


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float = 120.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _bucket(ctx, s3) -> str:
    """A versioned, tagged source and artifact bucket holding the source archive."""
    name = ctx.unique_name("sim2real-cpls-").lower().replace("_", "-")[:63]

    def drain() -> None:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=name)
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for page in pages
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"bucket objects not deleted: {errors[:3]!r}")
        s3.delete_bucket(Bucket=name)

    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(drain, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("note.txt", "summary relation input\n")
    s3.put_object(Bucket=name, Key=_SOURCE_KEY, Body=archive.getvalue())
    return name


def _role(ctx, iam, bucket: str) -> str:
    """A role CodePipeline assumes, allowed only the bucket it reads and writes."""
    name = ctx.unique_name("sim2real-cpls-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codepipeline.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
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
                "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket",
            ],
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"),
        "NoSuchEntity",
    ))
    return arn


def _declaration(name: str, role_arn: str, bucket: str, mode: str) -> dict:
    return {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "executionMode": mode,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {
                "name": "Source",
                "actions": [{
                    "name": "Read",
                    "actionTypeId": {"category": "Source", "owner": "AWS",
                                     "provider": "S3", "version": "1"},
                    "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                      "PollForSourceChanges": "false"},
                    "outputArtifacts": [{"name": "Src"}],
                }],
            },
            {
                "name": "Gate",
                "actions": [{
                    "name": "SignOff",
                    "actionTypeId": {"category": "Approval", "owner": "AWS",
                                     "provider": "Manual", "version": "1"},
                }],
            },
        ],
    }


def _create(cp, declaration: dict) -> None:
    """CreatePipeline, retried only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(_ASSUME_ATTEMPTS):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[_TAG])
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]:
                raise
            if attempt == _ASSUME_ATTEMPTS - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _stop_executions(ctx, cp, name: str) -> None:
    """Abandon every running execution of ``name`` and wait until none is running."""
    def running() -> list:
        pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
        return [
            e for page in pages for e in page["pipelineExecutionSummaries"]
            if e["status"] in ("InProgress", "Stopping")
        ]

    try:
        active = running()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for e in active:
        if e["status"] == "InProgress":
            try:
                cp.stop_pipeline_execution(pipelineName=name,
                                           pipelineExecutionId=e["pipelineExecutionId"],
                                           abandon=True, reason="teardown")
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in (
                    "PipelineExecutionNotStoppableException", "DuplicatedStopRequestException"
                ):
                    raise
    _poll(running, lambda r: r == [], f"executions of {name} to stop", budget_s=45.0)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _walk(cp) -> tuple:
    """``(names, tokens)`` of a ListPipelines walk at maxResults 1: each page's issued token."""
    names, tokens, token = [], [], None
    for _ in range(500):
        kw = {"maxResults": 1}
        if token:
            kw["nextToken"] = token
        page = cp.list_pipelines(**kw)
        names += [p["name"] for p in page["pipelines"]]
        token = page.get("nextToken")
        tokens.append(token)
        if not token:
            return names, tokens
    raise AssertionError("ListPipelines still paging after 500 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPipelines refuses a nextToken it never issued with InvalidNextTokenException.

    A token it issued at maxResults 1 resumes the walk at the caller's next pipeline.
    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ListPipelines.html
    """
    cp = ctx.client("codepipeline")
    bucket = _bucket(ctx, ctx.client("s3"))
    role_arn = _role(ctx, ctx.client("iam"), bucket)
    own = [ctx.unique_name("sim2real-cplt-a-")[:100], ctx.unique_name("sim2real-cplt-b-")[:100]]
    for name in own:
        _create(cp, _declaration(name, role_arn, bucket, "SUPERSEDED"))
        ctx.on_cleanup(_teardown(lambda n=name: cp.delete_pipeline(name=n),
                                 "PipelineNotFoundException"))
        ctx.on_cleanup(lambda n=name: _stop_executions(ctx, cp, n))

    names, tokens = _poll(lambda: _walk(cp), lambda r: set(own) <= set(r[0]),
                          "both pipelines in a maxResults 1 walk")
    assert sorted(n for n in names if n in own) == sorted(own), (
        f"each own pipeline must be listed once, got {[n for n in names if n in own]!r}"
    )
    later = max(names.index(n) for n in own)
    issued = tokens[later - 1]
    assert issued is not None, f"the page before {names[later]!r} issued no nextToken"

    got = _refusal(lambda: cp.list_pipelines(maxResults=1, nextToken=_FORGED))
    assert got == _INVALID_TOKEN, f"forged nextToken: {got!r}, expected {_INVALID_TOKEN!r}"

    resumed = [p["name"] for p in cp.list_pipelines(maxResults=1, nextToken=issued)["pipelines"]]
    assert resumed == [names[later]], (
        f"the token issued before {names[later]!r} resumed at {resumed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
