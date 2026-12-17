"""update-pipeline-accepts-a-get-pipeline-document-still-carrying-metadata."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipeline-accepts-a-get-pipeline-document-still-carrying-metadata"
GROUP = "eventing"
SERVICES = ["cloudtrail", "codepipeline"]

_SOURCE_KEY = "bundle.zip"
_GATE_STAGE = "Gate"
_GATE_ACTION = "Hold"
_MARKER = "edited-after-read"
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
    role = ctx.unique_name("sim2real-xsvc-cpmeta-role-")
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


def _read_document(cp, name):
    """GetPipeline's answer as the JSON document it is on the wire, timestamps as epoch seconds."""
    got = cp.get_pipeline(name=name)
    meta = {k: (v.timestamp() if isinstance(v, datetime) else v) for k, v in got["metadata"].items()}
    return {"pipeline": got["pipeline"], "metadata": meta}


def _send_document(cp, document):
    """Sends ``document`` as the UpdatePipeline request body, every top-level member included;
    returns the answer and the JSON body that left the client, so the metadata is shown sent."""
    payload = json.dumps(document).encode()
    sent = []

    def swap(params, **_):
        params["body"] = payload

    def capture(request, **_):
        body = request.body
        sent.append(json.loads(body.decode() if isinstance(body, bytes) else body))

    events = cp.meta.events
    events.register("before-call.codepipeline.UpdatePipeline", swap)
    events.register("before-send.codepipeline.UpdatePipeline", capture)
    try:
        answer = cp.update_pipeline(pipeline=document["pipeline"])
    finally:
        events.unregister("before-call.codepipeline.UpdatePipeline", swap)
        events.unregister("before-send.codepipeline.UpdatePipeline", capture)
    assert sent, "the UpdatePipeline request never reached the send step"
    return answer, sent[-1]


def _gate_config(declaration):
    """The configuration of the approval action in the gate stage."""
    for stage in declaration["stages"]:
        if stage["name"] == _GATE_STAGE:
            return stage["actions"][0].get("configuration", {})
    raise AssertionError(f"stage {_GATE_STAGE!r} missing from {declaration!r}")


def _trail_records(ct, since, name):
    """Every UpdatePipeline management event since ``since`` whose request names ``name``."""
    found = []
    for page in ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "UpdatePipeline"}],
        StartTime=since,
    ):
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            body = (record.get("requestParameters") or {}).get("pipeline") or {}
            if body.get("name") == name:
                found.append(record)
    return found


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:eventing",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UpdatePipeline applies an edit sent with GetPipeline's metadata section still attached: the
    API ignores the metadata, bumps the version, and CloudTrail logs only the pipeline as the request.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/pipelines-edit.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")
    ct = ctx.client("cloudtrail")

    source_bucket = _bucket(ctx, s3, "sim2real-xsvc-cpmeta-src-")
    artifact_bucket = _bucket(ctx, s3, "sim2real-xsvc-cpmeta-art-")
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as zf:
        zf.writestr("readme.txt", "pipeline source")
    s3.put_object(Bucket=source_bucket, Key=_SOURCE_KEY, Body=zipped.getvalue())

    role_arn = _service_role(ctx, iam, [source_bucket, artifact_bucket])
    name = ctx.unique_name("sim2real-xsvc-cpmeta-")
    started = datetime.now(timezone.utc) - timedelta(minutes=2)
    _create_pipeline(cp, _declaration(name, role_arn, source_bucket, artifact_bucket))
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(cp, name), "PipelineNotFoundException"))

    before = cp.get_pipeline(name=name)["metadata"]
    document = _read_document(cp, name)
    meta = document["metadata"]
    assert set(meta) >= {"pipelineArn", "created", "updated"}, (
        f"GetPipeline metadata should hold pipelineArn, created and updated: actual {sorted(meta)!r}"
    )
    pipeline_arn = meta["pipelineArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:codepipeline:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
        pipeline_arn,
    ), f"metadata.pipelineArn {pipeline_arn!r} is not this pipeline's ARN"
    assert document["pipeline"]["version"] == 1, (
        f"a new pipeline is version 1: actual {document['pipeline']['version']!r}"
    )
    assert _gate_config(document["pipeline"]) == {}, (
        f"the gate action starts with no configuration: actual {_gate_config(document['pipeline'])!r}"
    )

    document["pipeline"]["stages"][1]["actions"][0]["configuration"] = {"CustomData": _MARKER}
    reply, body = _send_document(cp, document)
    assert sorted(body) == ["metadata", "pipeline"], (
        f"the request body should hold pipeline and metadata: actual members {sorted(body)!r}"
    )
    assert body["metadata"].get("pipelineArn") == pipeline_arn, (
        "the sent metadata should carry this pipeline's ARN: actual one "
        f"{'is missing' if 'pipelineArn' not in body['metadata'] else 'differs'}"
    )
    answer = reply["pipeline"]
    assert answer["version"] == 2, f"the update should answer version 2: actual {answer['version']!r}"
    assert _gate_config(answer) == {"CustomData": _MARKER}, (
        f"the update should echo the edit: actual {_gate_config(answer)!r}"
    )

    now = cp.get_pipeline(name=name)
    assert now["pipeline"]["version"] == 2, (
        f"GetPipeline should read version 2 after the update: actual {now['pipeline']['version']!r}"
    )
    assert _gate_config(now["pipeline"]) == {"CustomData": _MARKER}, (
        f"GetPipeline should read the applied edit: actual {_gate_config(now['pipeline'])!r}"
    )
    assert now["metadata"]["pipelineArn"] == pipeline_arn, (
        f"the pipeline ARN is unchanged by the update: actual {now['metadata']['pipelineArn']!r}"
    )
    assert now["metadata"]["created"] == before["created"], (
        f"created stays {before['created']!r} after the update: actual {now['metadata']['created']!r}"
    )
    assert now["metadata"]["updated"] > before["updated"], (
        f"updated should move past {before['updated']!r}: actual {now['metadata']['updated']!r}"
    )

    deadline = time.monotonic() + _TRAIL_WAIT_S
    while True:
        records = _trail_records(ct, started, name)
        if records:
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"no UpdatePipeline event for the pipeline reached LookupEvents within "
                f"{_TRAIL_WAIT_S:.0f}s: expected 1, actual 0"
            )
        time.sleep(2.0)
    for record in records:
        assert record["eventSource"] == "codepipeline.amazonaws.com", (
            f"eventSource should be codepipeline.amazonaws.com: actual {record['eventSource']!r}"
        )
        assert record.get("errorCode") is None, (
            f"the accepted update carries no errorCode: actual {record.get('errorCode')!r}"
        )
        assert record["readOnly"] is False, f"UpdatePipeline is a write: readOnly {record['readOnly']!r}"
        logged = record["requestParameters"]
        assert sorted(logged) == ["pipeline"], (
            f"the logged request should hold only the pipeline: actual members {sorted(logged)!r}"
        )
        assert _gate_config(logged["pipeline"]) == {"CustomData": _MARKER}, (
            f"the logged request should carry the edit: actual {_gate_config(logged['pipeline'])!r}"
        )
        assert record["responseElements"]["pipeline"]["version"] == 2, (
            "the logged response should name version 2: actual "
            f"{record['responseElements']['pipeline'].get('version')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
