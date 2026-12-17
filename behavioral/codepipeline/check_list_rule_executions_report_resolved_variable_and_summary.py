"""list-rule-executions-report-resolved-variable-and-summary."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rule-executions-report-resolved-variable-and-summary"
GROUP = "stage-conditions"
SERVICES = ["codepipeline"]

_SOURCE_KEY = "release/bundle.zip"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("notes.txt", "release candidate for an action history read\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, budget_s: float = 240.0):
    """Poll ``read`` until ``done`` holds, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(budget_s, left - 30 if left else budget_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15)


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for page in pages
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for i in range(0, len(doomed), 500):
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed[i:i + 500]}).get("Errors")
        if errors:
            raise AssertionError(f"could not delete {len(errors)} object version(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _source_bucket(ctx, s3) -> tuple[str, str, bytes]:
    bucket = ctx.unique_name("sim2real-cp-src-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_bucket_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    body = _bundle()
    version_id = s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=body)["VersionId"]
    return bucket, version_id, body


def _service_role(ctx, iam, bucket: str, *extra: dict) -> str:
    name = ctx.unique_name("sim2real-cp-svc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codepipeline.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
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
                "s3:GetBucketVersioning", "s3:GetBucketAcl", "s3:GetBucketLocation",
                "s3:GetObjectTagging", "s3:GetObjectVersionTagging", "s3:ListBucket",
            ],
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
        }, *extra],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
    ))
    return arn


def _create_pipeline(cp, declaration: dict, **extra) -> None:
    """A fresh service role can be refused as unassumable for a few seconds; retry only that."""
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, **extra)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stop_then_delete(ctx, cp, name: str) -> None:
    try:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for run in runs:
        if run["status"] == "InProgress":
            cp.stop_pipeline_execution(
                pipelineName=name, pipelineExecutionId=run["pipelineExecutionId"], abandon=True
            )
    for run in runs:
        _wait(
            ctx,
            lambda rid=run["pipelineExecutionId"]: cp.get_pipeline_execution(
                pipelineName=name, pipelineExecutionId=rid
            )["pipelineExecution"]["status"],
            lambda status: status in _TERMINAL,
            "the execution to stop",
            budget_s=90,
        )
    _teardown(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException")()


_OTHER_KEY = "release/other.zip"


def _entry_gate(rule: str, expected: str) -> dict:
    return {"conditions": [{
        "result": "FAIL",
        "rules": [{
            "name": rule,
            "ruleTypeId": {"category": "Rule", "owner": "AWS", "provider": "VariableCheck",
                           "version": "1"},
            "configuration": {"Variable": "#{FetchVars.ObjectKey}", "Value": expected,
                              "Operator": "EQ"},
        }],
    }]}


def _approval(name: str) -> dict:
    return {"name": name, "actionTypeId": {"category": "Approval", "owner": "AWS",
                                           "provider": "Manual", "version": "1"}}


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRuleExecutions reports each entry rule's resolved variable, its outcome and an
    executionResult summary, and a failed entry rule keeps its stage's actions from running.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")

    bucket, _, _ = _source_bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cp-gate-")
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Bundle",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "BundleOut"}],
                "namespace": "FetchVars",
            }]},
            {"name": "Open", "actions": [_approval("Opener")],
             "beforeEntry": _entry_gate("KeyMatches", _SOURCE_KEY)},
            {"name": "Shut", "actions": [_approval("Closer")],
             "beforeEntry": _entry_gate("KeyDiffers", _OTHER_KEY)},
        ],
    }
    _create_pipeline(cp, declaration, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _stop_then_delete(ctx, cp, name))

    execution_id = _wait(
        ctx,
        lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
        lambda r: len(r) >= 1,
        "the execution pipeline creation starts",
    )[0]["pipelineExecutionId"]

    def _pending_token():
        stage = next(s for s in cp.get_pipeline_state(name=name)["stageStates"]
                     if s["stageName"] == "Open")
        latest = (stage.get("actionStates") or [{}])[0].get("latestExecution") or {}
        return latest.get("token") if latest.get("status") == "InProgress" else None

    token = _wait(ctx, _pending_token, bool, "the approval behind the passing gate to start")
    cp.put_approval_result(
        pipelineName=name, stageName="Open", actionName="Opener",
        result={"summary": "gate passed", "status": "Approved"}, token=token,
    )
    final = _wait(
        ctx,
        lambda: cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=execution_id)[
            "pipelineExecution"]["status"],
        lambda status: status in _TERMINAL,
        "the execution to finish",
    )
    rules = _wait(
        ctx,
        lambda: [
            d
            for page in cp.get_paginator("list_rule_executions").paginate(
                pipelineName=name, filter={"pipelineExecutionId": execution_id}
            )
            for d in page["ruleExecutionDetails"]
        ],
        lambda h: {d["ruleName"] for d in h if d.get("status") in _TERMINAL}
        >= {"KeyDiffers", "KeyMatches"},
        "both entry rules to be listed with a final status",
        budget_s=90,
    )
    # The approval behind the passing gate is the positive control for the gated stage's absence.
    actions = _wait(
        ctx,
        lambda: [
            d
            for page in cp.get_paginator("list_action_executions").paginate(
                pipelineName=name, filter={"pipelineExecutionId": execution_id}
            )
            for d in page["actionExecutionDetails"]
        ],
        lambda h: {(d["stageName"], d.get("status")) for d in h}
        >= {("Fetch", "Succeeded"), ("Open", "Succeeded")},
        "the source and the approval behind the passing gate to be listed as succeeded",
        budget_s=90,
    )
    assert final == "Failed", f"an execution whose second gate fails ended {final!r}"
    by_rule = {d["ruleName"]: d for d in rules}
    assert sorted(by_rule) == ["KeyDiffers", "KeyMatches"] and len(rules) == 2, (
        f"expected one entry per entry rule, got {[d['ruleName'] for d in rules]!r}"
    )
    rule_type = {"category": "Rule", "owner": "AWS", "provider": "VariableCheck", "version": "1"}
    outcomes = {"KeyMatches": ("Open", _SOURCE_KEY, "Succeeded"),
                "KeyDiffers": ("Shut", _OTHER_KEY, "Failed")}
    for rule, (stage, expected, status) in outcomes.items():
        d = by_rule[rule]
        assert d["pipelineExecutionId"] == execution_id and d["stageName"] == stage, (
            f"{rule} entry names execution/stage {d['pipelineExecutionId']!r}/{d['stageName']!r}"
        )
        assert d["status"] == status, f"{rule} ended {d['status']!r}, expected {status!r}"
        assert d["input"]["ruleTypeId"] == rule_type, (
            f"{rule} ruleTypeId is {d['input']['ruleTypeId']!r}"
        )
        resolved = {"Operator": "EQ", "Value": expected, "Variable": _SOURCE_KEY}
        assert d["input"]["resolvedConfiguration"] == resolved, (
            f"{rule} resolvedConfiguration is {d['input']['resolvedConfiguration']!r}, expected the "
            f"source's object key substituted: {resolved!r}"
        )
        assert d["input"]["configuration"]["Variable"] == "#{FetchVars.ObjectKey}", (
            f"{rule} configuration lost its variable reference: {d['input']['configuration']!r}"
        )
        assert d["startTime"] <= d["lastUpdateTime"], f"{rule} times are out of order: {d!r}"

    passed = by_rule["KeyMatches"]["output"]["executionResult"]
    failed = by_rule["KeyDiffers"]["output"]["executionResult"]
    passed_summary = passed.get("externalExecutionSummary")
    assert isinstance(passed_summary, str) and passed_summary, (
        f"the passing rule has no summary: {passed!r}"
    )
    assert _OTHER_KEY not in passed_summary, (
        f"the passing rule's summary {passed_summary!r} names the other rule's expected value"
    )
    assert "errorDetails" not in passed, f"the passing rule carries error details: {passed!r}"
    assert failed.get("errorDetails", {}).get("code") == "JobFailed", (
        f"the failing rule's errorDetails are {failed.get('errorDetails')!r}, expected code JobFailed"
    )
    summary = failed.get("externalExecutionSummary", "")
    assert _OTHER_KEY in summary and _SOURCE_KEY in summary, (
        f"the failing rule's summary {summary!r} does not name both the expected value "
        f"{_OTHER_KEY!r} and the resolved value {_SOURCE_KEY!r}"
    )
    assert summary != passed_summary, (
        f"passing and failing rules share one summary: {summary!r}"
    )

    ran = sorted((a["stageName"], a["status"]) for a in actions)
    assert ran == [("Fetch", "Succeeded"), ("Open", "Succeeded")], (
        f"actions that ran: {ran!r}; the stage behind the failed gate must run none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
