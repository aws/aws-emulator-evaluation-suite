"""list-rule-executions-max-results-pages-each-rule-once."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rule-executions-max-results-pages-each-rule-once"
GROUP = "stage-conditions"
SERVICES = ["codepipeline"]

_TAG = {"Key": "sim2real", "Value": "list-rule-executions-max-results-pages-each-rule-once"}

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _past_source(cp, pipeline: str, budget_s: float = 300) -> str:
    """Execution id of the first run once its Source stage succeeds; a failed source read (a
    just-made role not yet usable) is retried until the deadline, which raises."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        source = cp.get_pipeline_state(name=pipeline)["stageStates"][0].get("latestExecution", {})
        if source.get("status") == "Succeeded":
            execution = source["pipelineExecutionId"]
            assert _UUID.fullmatch(execution), f"the execution id is not a UUID ({len(execution)} chars)"
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"the first execution's Source stage did not succeed within {budget_s:.0f}s")
        if source.get("status") == "Failed":
            cp.retry_stage_execution(pipelineName=pipeline, stageName="Source",
                                     pipelineExecutionId=source["pipelineExecutionId"], retryMode="FAILED_ACTIONS")
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)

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


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRuleExecutions returns at most maxResults rule executions per page with a nextToken for
    the rest; the pages together hold each evaluated rule exactly once, the same set one call returns.
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cprule-")[:63].lower()
    pipeline = ctx.unique_name("sim2real-cprule-")
    cp_role = ctx.unique_name("sim2real-cprule-p-")[:64]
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
    rule_names = ["CheckOne", "CheckTwo", "CheckThree"]
    entry = {"conditions": [{"result": "FAIL", "rules": [{
        "name": rule,
        "ruleTypeId": {"category": "Rule", "owner": "AWS", "provider": "VariableCheck", "version": "1"},
        "configuration": {"Variable": "#{SourceVariables.VersionId}", "Operator": "NE",
                          "Value": f"not-a-version-{rule.lower()}"},
    } for rule in rule_names]}]}
    declaration = {
        "name": pipeline, "roleArn": cp_role_arn, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [source_stage, {"name": "Gate", "beforeEntry": entry, "actions": [approval]}],
    }
    _create_with_role_retry(lambda: cp.create_pipeline(pipeline=declaration, tags=[{"key": _TAG["Key"], "value": _TAG["Value"]}]))
    ctx.on_cleanup(lambda: _retire_pipeline(cp, pipeline))

    execution = _past_source(cp, pipeline)
    scope = {"pipelineExecutionId": execution}

    def evaluated():
        page = cp.list_rule_executions(pipelineName=pipeline, filter=scope)
        done = [r for r in page["ruleExecutionDetails"] if r["status"] not in ("InProgress",)]
        return page if len(done) == len(rule_names) and "nextToken" not in page else None

    whole = _poll(evaluated, "all three entry rules finishing", 400)
    statuses = {r["ruleName"]: r["status"] for r in whole["ruleExecutionDetails"]}
    assert statuses == {rule: "Succeeded" for rule in rule_names}, f"rule outcomes were {statuses!r}"
    everything = sorted(r["ruleExecutionId"] for r in whole["ruleExecutionDetails"])
    for rule_execution in everything:
        assert isinstance(rule_execution, str) and 1 <= len(rule_execution) <= 200, (
            f"a ruleExecutionId is not a 1-200 character string: {type(rule_execution).__name__} "
            f"of length {len(rule_execution) if isinstance(rule_execution, str) else 'n/a'}")
    assert len(set(everything)) == len(rule_names), (
        f"{len(rule_names)} rules gave {len(set(everything))} distinct ruleExecutionIds")

    for size in (1, 2):
        seen, pages, token = [], [], None
        for _ in range(len(rule_names) + 1):
            kwargs = {"nextToken": token} if token else {}
            page = cp.list_rule_executions(pipelineName=pipeline, filter=scope, maxResults=size, **kwargs)
            pages.append(len(page["ruleExecutionDetails"]))
            seen.extend(r["ruleExecutionId"] for r in page["ruleExecutionDetails"])
            token = page.get("nextToken")
            if not token:
                break
        expected_pages = [size] * (len(rule_names) // size) + ([len(rule_names) % size] if len(rule_names) % size else [])
        assert pages == expected_pages, f"maxResults={size} gave page sizes {pages!r}, expected {expected_pages!r}"
        assert sorted(seen) == everything, (
            f"maxResults={size} pages held {len(seen)} ids ({len(set(seen))} distinct); one call held {len(everything)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
