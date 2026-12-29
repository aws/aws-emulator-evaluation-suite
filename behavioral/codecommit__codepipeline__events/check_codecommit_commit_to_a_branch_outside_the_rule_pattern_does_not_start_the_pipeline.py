"""codecommit-commit-to-a-branch-outside-the-rule-pattern-does-not-start-the-pipeline."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codecommit-commit-to-a-branch-outside-the-rule-pattern-does-not-start-the-pipeline"
GROUP = "event-driven-start"
SERVICES = ["codecommit", "codepipeline", "events"]

_LABEL = "cc-branch-event-filter"
_KEY = "input/payload.zip"
_BRANCH = "main"
_OTHER = "release"
_EXEC_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_COMMIT_ID = re.compile(r"[0-9a-f]{40}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 120))


def _drop_bucket(s3, bucket: str) -> None:
    """Every version goes first; a versioned bucket refuses deletion while one remains."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if failed:
                raise AssertionError(f"{len(failed)} version(s) were not deleted: {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, iam, principal: str, allow: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-ccev-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": allow}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _make_pipeline(ctx, cp, spec: dict) -> None:
    """A role created moments ago is refused as not assumable until IAM propagates it."""
    deadline = time.monotonic() + _remaining(ctx, 150)
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=spec, tags=[{"key": "sim2real", "value": _LABEL}])
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidStructureException"
                    or "AssumeRole" not in err["Message"] or time.monotonic() > deadline):
                raise
        time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
    raise AssertionError("CreatePipeline kept refusing the new role after 10 attempts")


def _runs(cp, pipeline: str) -> list:
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline)
    return [s for page in pages for s in page["pipelineExecutionSummaries"]]


def _stop_all(cp, pipeline: str) -> None:
    """Abandon what the approval gate holds, then wait for every execution to settle."""
    for summary in _runs(cp, pipeline):
        if summary["status"] == "InProgress":
            try:
                cp.stop_pipeline_execution(
                    pipelineName=pipeline, pipelineExecutionId=summary["pipelineExecutionId"],
                    abandon=True, reason="finished")
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "PipelineExecutionNotStoppableException":
                    raise
    deadline = time.monotonic() + 90
    while True:
        moving = [s["pipelineExecutionId"] for s in _runs(cp, pipeline)
                  if s["status"] in ("InProgress", "Stopping")]
        if not moving:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(moving)} execution(s) never settled after the stop")
        time.sleep(2)


def _push_until_started(ctx, cc, cp, repo: str, branch: str, parent: str, pipeline: str,
                        rule_arn: str, seen: set):
    """Commit to ``branch`` until the rule starts an execution: ``(latency, executions, head)``.

    A target role EventBridge cannot assume yet drops the event, so each retry is a new commit.
    """
    deadline = time.monotonic() + _remaining(ctx, 420)
    for attempt in range(8):
        parent = _commit(cc, repo, branch, parent, f"{branch} revision {attempt}")
        pushed = time.monotonic()
        while time.monotonic() - pushed < 45:
            found = _by_rule(cp, pipeline, rule_arn, seen)
            if found:
                return time.monotonic() - pushed, found, parent
            time.sleep(2)
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"no commit to {branch!r} started an execution through its rule")


def _by_rule(cp, pipeline: str, rule_arn: str, seen: set) -> list:
    return [s for s in _runs(cp, pipeline)
            if s["pipelineExecutionId"] not in seen
            and s.get("trigger", {}).get("triggerType") == "CloudWatchEvent"
            and s["trigger"].get("triggerDetail") == rule_arn]


def _commit_id(made: dict, parent: str | None) -> str:
    """PutFile names the new commit by its 40-hex SHA-1, distinct from the parent it extends."""
    commit = made["commitId"]
    assert _COMMIT_ID.fullmatch(commit), f"PutFile returned commit id {commit!r}, not 40 hex digits"
    assert commit != parent, "PutFile returned the parent's commit id for a new commit"
    return commit


def _commit(cc, repo: str, branch: str, parent: str, body: str) -> str:
    return _commit_id(cc.put_file(repositoryName=repo, branchName=branch, parentCommitId=parent,
                                  fileContent=body.encode(), filePath="notes.txt",
                                  commitMessage="update notes"), parent)


def _branch_rule(ctx, events, repo_arn: str, branch: str, target_role: str,
                 pipeline_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-ccev-")
    pattern = {"source": ["aws.codecommit"], "detail-type": ["CodeCommit Repository State Change"],
               "resources": [repo_arn],
               "detail": {"event": ["referenceUpdated"], "referenceType": ["branch"],
                          "referenceName": [branch]}}
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda n=name: events.delete_rule(Name=n),
                             "ResourceNotFoundException"))
    assert arn == f"arn:aws:events:{ctx.region}:{ctx.account}:rule/{name}", (
        f"PutRule returned an ARN of unexpected form for {name!r}")
    added = events.put_targets(Rule=name, Targets=[
        {"Id": "start-pipeline", "Arn": pipeline_arn, "RoleArn": target_role}])
    ctx.on_cleanup(_teardown(lambda n=name: events.remove_targets(Rule=n, Ids=["start-pipeline"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the pipeline: {added!r}"
    return arn


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule whose pattern names one branch ignores commits to another branch of the same
    repository while a sibling rule matching that other branch starts the pipeline.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/pipelines-trigger-source-repo-changes-cfn.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cc = ctx.client("codecommit")
    cp = ctx.client("codepipeline")
    events = ctx.client("events")
    pipeline = ctx.unique_name("sim2real-xsvc-ccev-")
    pipeline_arn = f"arn:aws:codepipeline:{ctx.region}:{ctx.account}:{pipeline}"

    bucket = ctx.unique_name("sim2real-xsvc-ccev-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"release payload")

    target_role = _service_role(ctx, iam, "events.amazonaws.com", [{
        "Effect": "Allow", "Action": "codepipeline:StartPipelineExecution",
        "Resource": pipeline_arn}])
    run_role = _service_role(ctx, iam, "codepipeline.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning",
                   "s3:PutObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])

    repo = ctx.unique_name("sim2real-xsvc-ccev-")
    repo_arn = cc.create_repository(
        repositoryName=repo, repositoryDescription="sim2real branch filter source",
        tags={"sim2real": _LABEL})["repositoryMetadata"]["Arn"]
    ctx.on_cleanup(lambda r=repo: cc.delete_repository(repositoryName=r))
    assert repo_arn == f"arn:aws:codecommit:{ctx.region}:{ctx.account}:{repo}", (
        f"CreateRepository returned an ARN of unexpected form for {repo!r}")
    main_head = _commit_id(cc.put_file(repositoryName=repo, branchName=_BRANCH,
                                       fileContent=b"first", filePath="notes.txt",
                                       commitMessage="first commit"), None)
    cc.create_branch(repositoryName=repo, branchName=_OTHER, commitId=main_head)
    other_head = main_head

    _make_pipeline(ctx, cp, {
        "name": pipeline, "roleArn": run_role, "pipelineType": "V2",
        "executionMode": "PARALLEL",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Payload", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Payload"}]}]},
            {"name": "Hold", "actions": [{
                "name": "Review", "runOrder": 1,
                "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                 "version": "1"}}]},
        ],
    })
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline),
                             "PipelineNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _stop_all(cp, pipeline), "PipelineNotFoundException"))
    published = cp.get_pipeline(name=pipeline)["metadata"]["pipelineArn"]
    assert published == pipeline_arn, f"GetPipeline published {published!r} for the pipeline"

    main_rule = _branch_rule(ctx, events, repo_arn, _BRANCH, target_role, pipeline_arn)
    other_rule = _branch_rule(ctx, events, repo_arn, _OTHER, target_role, pipeline_arn)
    before = {s["pipelineExecutionId"] for s in _runs(cp, pipeline)}

    latency, matched, main_head = _push_until_started(
        ctx, cc, cp, repo, _BRANCH, main_head, pipeline, main_rule, before)
    assert _EXEC_ID.fullmatch(matched[0]["pipelineExecutionId"]), (
        f"execution id {matched[0]['pipelineExecutionId']!r} is not a UUID")

    # The sibling rule saw the same commits; it is held to three times the matching rule's latency.
    window = max(10.0, 3.0 * latency)
    stray: list = []
    until = time.monotonic() + window
    while time.monotonic() < until:
        stray = _by_rule(cp, pipeline, other_rule, before)
        if stray:
            break
        time.sleep(2)
    assert stray == [], (
        f"the {_OTHER!r} rule started {len(stray)} execution(s) on commits to {_BRANCH!r}: "
        f"{[s['trigger'] for s in stray]!r}")

    known = {s["pipelineExecutionId"] for s in _runs(cp, pipeline)}
    _, restored, _ = _push_until_started(
        ctx, cc, cp, repo, _OTHER, other_head, pipeline, other_rule, known)
    restored_id = restored[0]["pipelineExecutionId"]
    assert _EXEC_ID.fullmatch(restored_id), f"execution id {restored_id!r} is not a UUID"
    record = cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=restored_id)["pipelineExecution"]
    assert record["trigger"] == {"triggerType": "CloudWatchEvent", "triggerDetail": other_rule}, (
        f"the execution after a commit to {_OTHER!r} reported trigger {record['trigger']!r}")

    _stop_all(cp, pipeline)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
