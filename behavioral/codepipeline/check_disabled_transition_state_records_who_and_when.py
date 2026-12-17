"""disabled-transition-state-records-who-and-when."""
from __future__ import annotations

import io
import json
import time
import zipfile

from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-transition-state-records-who-and-when"
GROUP = "stage-transitions"
SERVICES = ["codepipeline"]

_TAG = {"Key": "sim2real", "Value": "disabled-transition-state-records-who-and-when"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, what: str, budget_s: float):
    """Return the first truthy ``read()``, backing off from 1 s; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)


def _make_role(iam, name: str, principal: str, policy: dict) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(iam, name: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    def purge() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)

    _teardown(purge, "NoSuchBucket")()


def _retire_pipeline(cp, name: str) -> None:
    """Abandon any running execution, wait for it to settle, then delete the pipeline."""
    try:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for run in runs:
        if run["status"] == "InProgress":
            _teardown(lambda rid=run["pipelineExecutionId"]: cp.stop_pipeline_execution(
                pipelineName=name, pipelineExecutionId=rid, abandon=True, reason="check teardown"),
                "PipelineExecutionNotStoppableException", "DuplicatedStopRequestException")()

    def settled():
        live = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
        return not any(r["status"] in ("InProgress", "Stopping") for r in live)

    _poll(settled, "the abandoned executions stopping", 240)
    cp.delete_pipeline(name=name)


def _source_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload.txt", "pipeline input\n")
    return buf.getvalue()


def _create_with_role_retry(create, budget_s: float = 90):
    """Retry a create only while a just-made role is not yet usable by the service."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidStructureException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 12.0)
    raise AssertionError("the service never accepted the freshly created role")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A disabled transition reports in GetPipelineState its reason, the caller who disabled it and
    when; disabling again and enabling each stamp a newer time. Each stamp lies within 10 s of its
    own call (runner clock skew) and after the pipeline's creation and the previous change.
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cpstate-")[:63].lower()
    pipeline = ctx.unique_name("sim2real-cpstate-")
    cp_role = ctx.unique_name("sim2real-cpstate-p-")[:64]
    bucket_arn = f"arn:aws:s3:::{bucket}"

    ctx.on_cleanup(lambda: _drop_role(iam, cp_role))
    cp_role_arn = _make_role(iam, cp_role, "codepipeline.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": [bucket_arn, f"{bucket_arn}/*"],
                       "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                  "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"]}],
    })

    # S3 takes no LocationConstraint for its us-east-1 home Region.
    create_args = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **create_args)
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="source/input.zip", Body=_source_zip())

    source_stage = {"name": "Source", "actions": [{
        "name": "Fetch",
        "namespace": "SourceVariables",
        "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
        "configuration": {"S3Bucket": bucket, "S3ObjectKey": "source/input.zip", "PollForSourceChanges": "false"},
        "outputArtifacts": [{"name": "Fetched"}],
        "runOrder": 1,
    }]}
    approval = {"name": "SignOff", "runOrder": 1,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"}}
    declaration = {
        "name": pipeline, "roleArn": cp_role_arn, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [source_stage, {"name": "Hold", "actions": [approval]}],
    }
    _create_with_role_retry(lambda: cp.create_pipeline(pipeline=declaration, tags=[{"key": _TAG["Key"], "value": _TAG["Value"]}]))
    ctx.on_cleanup(lambda: _retire_pipeline(cp, pipeline))
    caller = ctx.client("sts").get_caller_identity()["Arn"]

    def hold_inbound() -> dict:
        stage = next(s for s in cp.get_pipeline_state(name=pipeline)["stageStates"] if s["stageName"] == "Hold")
        return stage["inboundTransitionState"]

    created = cp.get_pipeline(name=pipeline)["metadata"]["created"]
    # The runner clock and the service clock may differ by a few seconds.
    slack = 10

    def change(act, label: str, previous):
        """Run ``act`` and return the inbound state after it, its stamp inside the call window."""
        # fixed-wait: separates two service stamps so a kept stamp cannot equal a fresh one.
        time.sleep(2)
        before = datetime.now(timezone.utc)
        act()
        after = datetime.now(timezone.utc)
        state = hold_inbound()
        stamped = state["lastChangedAt"]
        assert (before - stamped).total_seconds() < slack and (stamped - after).total_seconds() < slack, (
            f"{label}: lastChangedAt {stamped.isoformat()} is outside its call window "
            f"{before.isoformat()}..{after.isoformat()}")
        assert stamped > previous, (
            f"{label}: lastChangedAt {stamped.isoformat()} is not after {previous.isoformat()}")
        return state

    first_reason = "frozen for review"
    first = change(lambda: cp.disable_stage_transition(
        pipelineName=pipeline, stageName="Hold", transitionType="Inbound", reason=first_reason),
        "first disable", created)
    assert first["enabled"] is False, f"the disabled transition reads enabled={first['enabled']!r}"
    assert first["disabledReason"] == first_reason, f"disabledReason is {first.get('disabledReason')!r}"
    assert first["lastChangedBy"] == caller, (
        f"lastChangedBy has {len(first.get('lastChangedBy', ''))} chars and is not the caller's ARN")

    second_reason = "still frozen"
    second = change(lambda: cp.disable_stage_transition(
        pipelineName=pipeline, stageName="Hold", transitionType="Inbound", reason=second_reason),
        "second disable", first["lastChangedAt"])
    assert second["enabled"] is False, f"a second disable reads enabled={second['enabled']!r}"
    assert second["disabledReason"] == second_reason, (
        f"a second disable kept reason {second.get('disabledReason')!r}, expected {second_reason!r}")
    assert second["lastChangedBy"] == caller, "lastChangedBy after the second disable is not the caller's ARN"

    source_state = next(s for s in cp.get_pipeline_state(name=pipeline)["stageStates"] if s["stageName"] == "Source")
    assert source_state.get("inboundTransitionState") == {"enabled": True}, (
        f"a never-changed transition reads {source_state.get('inboundTransitionState')!r}, expected enabled only")

    enabled = change(lambda: cp.enable_stage_transition(
        pipelineName=pipeline, stageName="Hold", transitionType="Inbound"),
        "enable", second["lastChangedAt"])
    assert enabled == {"enabled": True, "lastChangedBy": caller, "lastChangedAt": enabled["lastChangedAt"]}, (
        f"after enabling, the transition reads {sorted(enabled)!r} enabled={enabled.get('enabled')!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
