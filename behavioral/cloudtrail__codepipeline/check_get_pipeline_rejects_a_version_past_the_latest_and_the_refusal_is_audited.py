"""get-pipeline-rejects-a-version-past-the-latest-and-the-refusal-is-audited."""

from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-pipeline-rejects-a-version-past-the-latest-and-the-refusal-is-audited"
GROUP = "validation"
SERVICES = ["cloudtrail", "codepipeline"]

_SOURCE_KEY = "bundle.zip"
_GATE_STAGE = "Gate"
_GATE_ACTION = "Hold"
_MARKER = "second-revision"
_ROLE_WAIT_S = 120.0
_TRAIL_WAIT_S = 240.0  # management events reach LookupEvents minutes after the call
_BUCKET_WAIT_S = 180.0


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket):
    """Removes every object version and delete marker, then the bucket; raises past its deadline."""
    deadline = time.monotonic() + _BUCKET_WAIT_S
    while True:
        doomed = []
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                doomed.append({"Key": item["Key"], "VersionId": item["VersionId"]})
        for start in range(0, len(doomed), 1000):
            errors = s3.delete_objects(
                Bucket=bucket, Delete={"Objects": doomed[start : start + 1000]}
            ).get("Errors")
            if errors:
                raise RuntimeError(f"DeleteObjects left {len(errors)} object(s) in {bucket}")
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or time.monotonic() >= deadline:
                raise
        time.sleep(2.0)


def _bucket(ctx, s3, stem):
    name = ctx.unique_name(stem).lower()
    kw = {"Bucket": name}
    if ctx.region != "us-east-1":  # the one Region whose CreateBucket takes no LocationConstraint
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda b=name: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx, iam, buckets):
    role = ctx.unique_name("sim2real-xsvc-cpver-role-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "codepipeline.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    arns = [f"arn:aws:s3:::{b}" for b in buckets] + [f"arn:aws:s3:::{b}/*" for b in buckets]
    iam.put_role_policy(
        RoleName=role,
        PolicyName="artifact-access",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "s3:GetObject",
                            "s3:GetObjectVersion",
                            "s3:GetBucketVersioning",
                            "s3:PutObject",
                        ],
                        "Resource": arns,
                    }
                ],
            }
        ),
    )
    return iam.get_role(RoleName=role)["Role"]["Arn"]


def _declaration(name, role_arn, source_bucket, artifact_bucket):
    return {
        "name": name,
        "roleArn": role_arn,
        "artifactStore": {"type": "S3", "location": artifact_bucket},
        "stages": [
            {
                "name": "Fetch",
                "actions": [
                    {
                        "name": "Bundle",
                        "actionTypeId": {
                            "category": "Source",
                            "owner": "AWS",
                            "provider": "S3",
                            "version": "1",
                        },
                        "configuration": {
                            "S3Bucket": source_bucket,
                            "S3ObjectKey": _SOURCE_KEY,
                            "PollForSourceChanges": "false",
                        },
                        "outputArtifacts": [{"name": "Fetched"}],
                    }
                ],
            },
            {
                "name": _GATE_STAGE,
                "actions": [
                    {
                        "name": _GATE_ACTION,
                        "actionTypeId": {
                            "category": "Approval",
                            "owner": "AWS",
                            "provider": "Manual",
                            "version": "1",
                        },
                    }
                ],
            },
        ],
    }


def _create_pipeline(cp, declaration):
    """CreatePipeline checks it can assume the new role; IAM propagation shows as that refusal."""
    for attempt in range(10):
        try:
            return cp.create_pipeline(
                pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}]
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    raise AssertionError("unreachable")


def _stop_and_delete(cp, name):
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for run in page["pipelineExecutionSummaries"]:
            if run["status"] == "InProgress":
                try:
                    cp.stop_pipeline_execution(
                        pipelineName=name,
                        pipelineExecutionId=run["pipelineExecutionId"],
                        abandon=True,
                        reason="teardown",
                    )
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in (
                        "PipelineExecutionNotStoppableException",
                        "DuplicatedStopRequestException",
                    ):
                        raise
    cp.delete_pipeline(name=name)


def _gate_config(declaration):
    """The configuration of the approval action in the gate stage."""
    for stage in declaration["stages"]:
        if stage["name"] == _GATE_STAGE:
            return stage["actions"][0].get("configuration", {})
    raise AssertionError(f"stage {_GATE_STAGE!r} missing from {declaration!r}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result.get('pipeline')!r}")


def _reads_of(ct, since, name):
    """GetPipeline management events since ``since`` for ``name``, keyed by requested version."""
    by_version = {}
    for page in ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "GetPipeline"}],
        StartTime=since,
    ):
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            asked = record.get("requestParameters") or {}
            if asked.get("name") == name:
                by_version.setdefault(str(asked.get("version")), []).append(record)
    return by_version


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:eventing",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """After one update GetPipeline serves versions 1 and 2 and refuses version 3 with
    PipelineVersionNotFoundException, and CloudTrail records that refusal with its errorCode.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/pipelines-edit.html
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/monitoring-cloudtrail-logs.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")
    ct = ctx.client("cloudtrail")

    source_bucket = _bucket(ctx, s3, "sim2real-xsvc-cpver-src-")
    artifact_bucket = _bucket(ctx, s3, "sim2real-xsvc-cpver-art-")
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as zf:
        zf.writestr("readme.txt", "pipeline source")
    s3.put_object(Bucket=source_bucket, Key=_SOURCE_KEY, Body=zipped.getvalue())

    role_arn = _service_role(ctx, iam, [source_bucket, artifact_bucket])
    name = ctx.unique_name("sim2real-xsvc-cpver-")
    started = datetime.now(timezone.utc) - timedelta(minutes=2)
    _create_pipeline(cp, _declaration(name, role_arn, source_bucket, artifact_bucket))
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(cp, name), "PipelineNotFoundException"))

    first = cp.get_pipeline(name=name)
    assert first["pipeline"]["version"] == 1, (
        f"a new pipeline is version 1: actual {first['pipeline']['version']!r}"
    )
    edited = first["pipeline"]
    edited["stages"][1]["actions"][0]["configuration"] = {"CustomData": _MARKER}
    updated = cp.update_pipeline(pipeline=edited)["pipeline"]
    assert updated["version"] == 2, f"the update should answer version 2: actual {updated['version']!r}"

    old = cp.get_pipeline(name=name, version=1)["pipeline"]
    assert old["version"] == 1 and _gate_config(old) == {}, (
        f"version 1 should still read the original gate: actual version {old['version']!r} "
        f"configuration {_gate_config(old)!r}"
    )
    latest = cp.get_pipeline(name=name, version=2)["pipeline"]
    assert latest["version"] == 2 and _gate_config(latest) == {"CustomData": _MARKER}, (
        f"version 2 should read the edit: actual version {latest['version']!r} "
        f"configuration {_gate_config(latest)!r}"
    )

    code, message = _refusal(lambda: cp.get_pipeline(name=name, version=3))
    expected = (
        f"Account '{ctx.account}' does not have a pipeline with name '{name}' and version '3'."
    )
    assert (code, message) == ("PipelineVersionNotFoundException", expected), (
        f"version 3 should be refused as not found: actual {code!r} {message!r}"
    )
    current = cp.get_pipeline(name=name)["pipeline"]
    assert current["version"] == 2, (
        f"the refused read leaves the pipeline at version 2: actual {current['version']!r}"
    )

    deadline = time.monotonic() + _TRAIL_WAIT_S
    while True:
        reads = _reads_of(ct, started, name)
        if reads.get("3") and reads.get("2"):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"GetPipeline events for versions 2 and 3 did not both reach LookupEvents within "
                f"{_TRAIL_WAIT_S:.0f}s: actual versions seen {sorted(reads)!r}"
            )
        time.sleep(2.0)
    for record in reads["3"]:
        assert (record.get("errorCode"), record.get("errorMessage")) == (code, message), (
            f"the refused read is logged with its code and message: actual "
            f"{record.get('errorCode')!r} {record.get('errorMessage')!r}"
        )
        assert record["readOnly"] is True, f"GetPipeline is a read: readOnly {record['readOnly']!r}"
    for record in reads["2"]:
        assert record.get("errorCode") is None, (
            f"the served read of version 2 carries no errorCode: actual {record.get('errorCode')!r}"
        )
        assert record["eventSource"] == "codepipeline.amazonaws.com", (
            f"eventSource should be codepipeline.amazonaws.com: actual {record['eventSource']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
