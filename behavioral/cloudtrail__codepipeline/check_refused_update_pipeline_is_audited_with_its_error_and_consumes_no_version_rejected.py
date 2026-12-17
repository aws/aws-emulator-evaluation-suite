"""refused-update-pipeline-is-audited-with-its-error-and-consumes-no-version-rejected."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refused-update-pipeline-is-audited-with-its-error-and-consumes-no-version-rejected"
GROUP = "eventing"
SERVICES = ["cloudtrail", "codepipeline"]

_SOURCE_KEY = "bundle.zip"
_GATE_STAGE = "Gate"
_GATE_ACTION = "Hold"
_ROLE_WAIT_S = 120.0  # CreatePipeline refuses a role CodePipeline cannot assume yet
_TRAIL_WAIT_S = 600.0  # LookupEvents indexes a management event minutes after the call
_PRODUCED = "Bundle"  # the source output: only the approval's input count is wrong
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payload.txt", "refused update subject\n")
    return buf.getvalue()


def _empty_and_drop_bucket(s3, bucket):
    """Remove every object version and delete marker, then the bucket; a vanished bucket is done."""
    try:
        for _ in range(10):
            page = s3.list_object_versions(Bucket=bucket)
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if not doomed:
                break
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects refused {len(errors)} version(s): {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role):
    try:
        for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_pipeline(cp, pipeline):
    """Stop-and-abandon every open run, wait until none is open, then delete the pipeline."""
    deadline = time.monotonic() + 90.0
    try:
        while True:
            open_runs = [e["pipelineExecutionId"]
                         for page in cp.get_paginator("list_pipeline_executions").paginate(
                             pipelineName=pipeline)
                         for e in page["pipelineExecutionSummaries"]
                         if e["status"] in ("InProgress", "Stopping")]
            if not open_runs:
                break
            for run_id in open_runs:
                try:
                    cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id,
                                               abandon=True, reason="teardown")
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in (
                            "DuplicatedStopRequestException",
                            "PipelineExecutionNotStoppableException"):
                        raise
            if time.monotonic() > deadline:
                raise AssertionError(f"runs still open after 90s: {open_runs!r}")
            time.sleep(2)
        cp.delete_pipeline(name=pipeline)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PipelineNotFoundException":
            raise


def _declaration(pipeline, role_arn, bucket):
    return {
        "name": pipeline,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS",
                                 "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Bundle"}],
                "runOrder": 1,
            }]},
            {"name": _GATE_STAGE, "actions": [{
                "name": _GATE_ACTION,
                "actionTypeId": {"category": "Approval", "owner": "AWS",
                                 "provider": "Manual", "version": "1"},
                "configuration": {"CustomData": "first revision"},
                "runOrder": 1,
            }]},
        ],
    }


def _create_pipeline(cp, declaration):
    """CreatePipeline, retried only while it refuses the new role as not yet assumable."""
    deadline = time.monotonic() + _ROLE_WAIT_S
    while True:
        try:
            return cp.create_pipeline(pipeline=declaration,
                                      tags=[{"key": "sim2real", "value": CHECK}])
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidStructureException"
                    or "AssumeRole" not in err.get("Message", "")
                    or time.monotonic() > deadline):
                raise
            time.sleep(2)


def _gate_data(declaration):
    gate = [s for s in declaration["stages"] if s["name"] == _GATE_STAGE][0]
    return gate["actions"][0]["configuration"]["CustomData"]


def _records_by_request(ct, request_ids, since):
    """UpdatePipeline CloudTrail records keyed by requestID, for the ids in ``request_ids``."""
    found = {}
    for page in ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "UpdatePipeline"}],
            StartTime=since):
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("requestID") in request_ids:
                found[record["requestID"]] = record
    return found


def _with_data(declaration, data, needs=None):
    """A copy of ``declaration`` whose gate carries ``data`` and, if given, an input artifact."""
    copy = json.loads(json.dumps(declaration))
    action = [s for s in copy["stages"] if s["name"] == _GATE_STAGE][0]["actions"][0]
    action["configuration"]["CustomData"] = data
    if needs is not None:
        action["inputArtifacts"] = [{"name": needs}]
    return copy


@tags(
    "axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes", "dp:api",
    "plane:control", "plane:data",
)
def run(ctx) -> None:
    """An UpdatePipeline refused for giving a manual approval an input artifact leaves the pipeline at
    its version, CloudTrail audits the refusal with its error and no response, and the same update
    without that input then takes the very next version.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/monitoring-cloudtrail-logs.html
    """
    cp = ctx.client("codepipeline")
    ct = ctx.client("cloudtrail")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    pipeline = ctx.unique_name("sim2real-xsvc-audref-")
    role = ctx.unique_name("sim2real-xsvc-audref-role-")[:64]
    bucket = ctx.unique_name("sim2real-xsvc-audref-").lower()[:63]
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "codepipeline.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    partition = role_arn.split(":")[1]
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation",
                                       "s3:ListBucket"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="artifact-bucket", PolicyDocument=json.dumps(access))

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # the one Region whose CreateBucket refuses a LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_bundle())

    created = _create_pipeline(cp, _declaration(pipeline, role_arn, bucket))
    ctx.on_cleanup(lambda: _drop_pipeline(cp, pipeline))
    base = created["pipeline"]
    assert base["version"] == 1, f"a new pipeline is version {base['version']!r}"

    # Positive control: a valid update advances 1 -> 2.
    first = cp.update_pipeline(pipeline=_with_data(base, "second revision"))
    v2 = first["pipeline"]
    assert v2["version"] == 2, f"a valid update answered version {v2['version']!r}"

    # The one break: the manual approval consumes an artifact, and an approval takes no input.
    try:
        refused = cp.update_pipeline(pipeline=_with_data(v2, "refused revision", _PRODUCED))
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
        refused_id = exc.response["ResponseMetadata"]["RequestId"]
    else:
        raise AssertionError(f"an approval with an input artifact was accepted: {refused!r}")
    want = ("InvalidActionDeclarationException",
            f"Action {_GATE_ACTION} declares 1 input artifacts which is more than the maximum count (0)")
    assert got == want, f"refusal {got!r}, expected {want!r}"

    after = cp.get_pipeline(name=pipeline)["pipeline"]
    gate = [s for s in after["stages"] if s["name"] == _GATE_STAGE][0]["actions"][0]
    state = (after["version"], _gate_data(after), gate.get("inputArtifacts", []))
    assert state == (2, "second revision", []), f"(version, data, inputs) after the refusal {state!r}"

    # Restore: the identical edit without the bad input succeeds and takes version 3, not 4.
    third = cp.update_pipeline(pipeline=_with_data(v2, "refused revision"))
    v3 = third["pipeline"]
    assert v3["version"] == 3, f"the corrected update answered version {v3['version']!r}, expected 3"
    latest = cp.get_pipeline(name=pipeline)["pipeline"]
    assert (latest["version"], _gate_data(latest)) == (3, "refused revision"), (
        f"latest reads {(latest['version'], _gate_data(latest))!r}"
    )

    ids = {"control": first["ResponseMetadata"]["RequestId"], "refused": refused_id,
           "restored": third["ResponseMetadata"]["RequestId"]}
    malformed = sorted(k for k, v in ids.items() if not _UUID.fullmatch(v or ""))
    assert not malformed, f"RequestId not a UUID for {malformed!r}"
    distinct = len(set(ids.values()))
    assert distinct == 3, f"the three UpdatePipeline calls carry {distinct} distinct RequestIds"
    deadline = time.monotonic() + _TRAIL_WAIT_S
    while True:
        records = _records_by_request(ct, set(ids.values()), since)
        if len(records) == len(ids) or time.monotonic() > deadline:
            break
        time.sleep(2)
    missing = sorted(k for k, v in ids.items() if v not in records)
    assert not missing, f"no CloudTrail UpdatePipeline record within {_TRAIL_WAIT_S:.0f}s for {missing!r}"

    def _audit(record):
        request = (record.get("requestParameters") or {}).get("pipeline")
        response = (record.get("responseElements") or {}).get("pipeline")
        return (record["eventSource"], record.get("errorCode"), record.get("errorMessage"),
                None if request is None else (request["name"], request["version"], _gate_data(request)),
                None if response is None else response["version"])

    audits = {k: _audit(records[v]) for k, v in ids.items()}
    want = {
        "control": ("codepipeline.amazonaws.com", None, None,
                    (pipeline, 1, "second revision"), 2),
        # The refused call is audited with its error, and with neither request nor response body.
        "refused": ("codepipeline.amazonaws.com", got[0], got[1], None, None),
        "restored": ("codepipeline.amazonaws.com", None, None,
                     (pipeline, 2, "refused revision"), 3),
    }
    assert audits == want, f"UpdatePipeline records {audits!r}, expected {want!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
