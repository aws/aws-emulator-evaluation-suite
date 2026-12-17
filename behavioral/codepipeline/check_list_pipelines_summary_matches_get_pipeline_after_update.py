"""list-pipelines-summary-matches-get-pipeline-after-update."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pipelines-summary-matches-get-pipeline-after-update"
GROUP = "lifecycle"
SERVICES = ["codepipeline"]

_TAG = {"key": "sim2real", "value": CHECK}
_SOURCE_KEY = "input.zip"
#: A new role reaches CodePipeline within seconds to a minute; the bound only stops the retry.
_ASSUME_ATTEMPTS = 10
#: The fields a pipeline summary shares with GetPipeline.
_FIELDS = ("name", "version", "pipelineType", "executionMode", "created", "updated")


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


def _listed(cp, name: str) -> list:
    """Every ListPipelines summary named ``name``, across all pages."""
    pages = cp.get_paginator("list_pipelines").paginate()
    return [p for page in pages for p in page["pipelines"] if p["name"] == name]


def _view(get: dict) -> dict:
    """GetPipeline's answer in the summary's field names."""
    return {
        "name": get["pipeline"]["name"],
        "version": get["pipeline"]["version"],
        "pipelineType": get["pipeline"]["pipelineType"],
        "executionMode": get["pipeline"]["executionMode"],
        "created": get["metadata"]["created"],
        "updated": get["metadata"]["updated"],
    }


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pipeline's ListPipelines summary agrees with GetPipeline before and after an update.

    Name, version, type, execution mode and both timestamps match; the update moves both views.
    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ListPipelines.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _bucket(ctx, s3)
    role_arn = _role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cpls-")[:100]

    _create(cp, _declaration(name, role_arn, bucket, "QUEUED"))
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _stop_executions(ctx, cp, name))

    first = _view(cp.get_pipeline(name=name))
    assert (first["version"], first["pipelineType"], first["executionMode"]) == (
        1, "V2", "QUEUED"
    ), f"GetPipeline of the new pipeline: {first!r}"
    summary = _poll(lambda: _listed(cp, name), lambda r: len(r) == 1,
                    f"one ListPipelines summary for {name}")[0]
    got = {k: summary.get(k) for k in _FIELDS}
    assert got == first, f"ListPipelines summary {got!r} != GetPipeline {first!r}"

    current = cp.get_pipeline(name=name)["pipeline"]
    current["executionMode"] = "PARALLEL"
    updated = cp.update_pipeline(pipeline=current)["pipeline"]
    assert (updated["version"], updated["executionMode"]) == (2, "PARALLEL"), (
        f"UpdatePipeline answered version {updated['version']!r} mode "
        f"{updated['executionMode']!r}, expected 2 and 'PARALLEL'"
    )

    second = _view(cp.get_pipeline(name=name))
    assert (second["version"], second["executionMode"], second["created"]) == (
        2, "PARALLEL", first["created"]
    ), f"GetPipeline after the update {second!r}; created before {first['created']!r}"
    assert second["updated"] > first["updated"], (
        f"GetPipeline updated did not advance: {first['updated']!r} then {second['updated']!r}"
    )
    rows = _poll(lambda: _listed(cp, name),
                 lambda r: len(r) == 1 and r[0].get("version") == 2,
                 f"the ListPipelines summary of {name} to show version 2")
    after = {k: rows[0].get(k) for k in _FIELDS}
    assert after == second, f"ListPipelines summary {after!r} != GetPipeline {second!r}"
    assert (after["version"], after["updated"] > got["updated"]) == (2, True), (
        f"the ListPipelines summary did not move: before {got!r}, after {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
