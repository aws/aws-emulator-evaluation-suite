"""build-graph-task-waits-for-its-dependency-and-sees-its-own-variables."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-graph-task-waits-for-its-dependency-and-sees-its-own-variables"
GROUP = "batch"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_COMPUTE = "BUILD_GENERAL1_SMALL"
_DONE = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_BUILDSPEC = """version: 0.2
batch:
  build-graph:
    - identifier: upstream
      env:
        variables:
          GRAPH_STAGE: compile
    - identifier: downstream
      depend-on:
        - upstream
      env:
        variables:
          GRAPH_STAGE: package
env:
  exported-variables:
    - GRAPH_STAGE
    - CODEBUILD_BATCH_BUILD_IDENTIFIER
phases:
  build:
    commands:
      - echo "stage $GRAPH_STAGE in $CODEBUILD_BATCH_BUILD_IDENTIFIER"
"""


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _until_role_usable(call):
    """Repeat ``call`` while CodeBuild still cannot assume the freshly created role."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "assume" not in err.get("Message", "").lower():
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CodeBuild never accepted the new service role")


def _batch(cb, batch_id: str) -> dict:
    found = cb.batch_get_build_batches(ids=[batch_id])["buildBatches"]
    assert len(found) == 1, f"BatchGetBuildBatches returned {len(found)} batches for one id"
    return found[0]


def _batch_finished(ctx, cb, batch_id: str) -> dict:
    """Read the batch until its status is terminal, within what is left of the budget."""
    left = ctx.time_left()
    cap = 900.0 if left is None else max(5.0, min(900.0, left - 90))
    deadline = time.monotonic() + cap
    while True:
        batch = _batch(cb, batch_id)
        if batch["buildBatchStatus"] in _DONE:
            return batch
        if time.monotonic() > deadline:
            raise AssertionError(f"batch still {batch['buildBatchStatus']!r} after {cap:.0f}s")
        time.sleep(2)


def _end_batch(ctx, cb, batch_id: str) -> None:
    """Stop the batch if it still runs, wait for it to finish, then delete it and its builds."""
    if _batch(cb, batch_id)["buildBatchStatus"] not in _DONE:
        cb.stop_build_batch(id=batch_id)
    _batch_finished(ctx, cb, batch_id)
    cb.delete_build_batch(id=batch_id)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A build-graph task's build is held INITIALIZED and submitted only after the build of the task
    it depends on has ended, and each task's build runs with its own graph entry's variables.
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    project = ctx.unique_name("sim2real-behav-cbgraph-")
    role = ctx.unique_name("sim2real-behav-cbgraph-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    project_arn = f"arn:aws:codebuild:{ctx.region}:{ctx.account}:project/{project}"
    permissions = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/codebuild/{project}*"},
        {"Effect": "Allow",
         "Action": ["codebuild:StartBuild", "codebuild:StopBuild", "codebuild:RetryBuild"],
         "Resource": project_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="graph", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="graph"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/codebuild/{project}"))
    created = _until_role_usable(lambda: cb.create_project(
        name=project,
        source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE, "computeType": _COMPUTE,
                     "privilegedMode": False},
        serviceRole=role_arn,
        timeoutInMinutes=10,
        buildBatchConfig={"serviceRole": role_arn, "timeoutInMins": 20,
                          "restrictions": {"maximumBuildsAllowed": 2,
                                           "computeTypesAllowed": [_COMPUTE]}},
        tags=[{"key": "sim2real", "value": CHECK}],
    ))["project"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))
    assert created["arn"] == project_arn, f"project ARN {created['arn']!r}"

    batch_id = _until_role_usable(lambda: cb.start_build_batch(projectName=project))["buildBatch"]["id"]
    ctx.on_cleanup(_teardown(lambda: _end_batch(ctx, cb, batch_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(project)}:{_UUID}", batch_id), (
        f"batch id {batch_id!r} is not the project name and a UUID")

    batch = _batch_finished(ctx, cb, batch_id)
    assert batch["buildBatchStatus"] == "SUCCEEDED", (
        f"batch ended {batch['buildBatchStatus']!r}; phases {batch.get('phases')!r}")
    groups = {g["identifier"]: g for g in batch.get("buildGroups", [])}
    assert sorted(groups) == ["DOWNLOAD_SOURCE", "downstream", "upstream"], (
        f"build groups {sorted(groups)!r}")
    assert groups["downstream"].get("dependsOn") == ["upstream"], (
        f"downstream dependsOn {groups['downstream'].get('dependsOn')!r}")
    assert groups["upstream"].get("dependsOn", []) == [], (
        f"upstream dependsOn {groups['upstream'].get('dependsOn')!r}")

    build_arn = re.compile(
        rf"arn:[^:]+:codebuild:{re.escape(ctx.region)}:{ctx.account}:build/"
        rf"({re.escape(project)}:{_UUID})")
    build_ids = {}
    for name in ("upstream", "downstream"):
        arn = groups[name]["currentBuildSummary"]["arn"]
        match = build_arn.fullmatch(arn)
        assert match, f"{name} build ARN {arn!r} is not a build of project {project!r}"
        build_ids[name] = match.group(1)
    builds = {b["id"]: b for b in cb.batch_get_builds(ids=list(build_ids.values()))["builds"]}
    assert set(builds) == set(build_ids.values()), (
        f"BatchGetBuilds returned {len(builds)} of {len(build_ids)} graph builds")
    up, down = builds[build_ids["upstream"]], builds[build_ids["downstream"]]
    for name, build in (("upstream", up), ("downstream", down)):
        assert build["buildStatus"] == "SUCCEEDED", f"{name} build ended {build['buildStatus']!r}"
        assert build.get("buildBatchArn") == batch["arn"], (
            f"{name} build names batch {build.get('buildBatchArn')!r}")
    phases = {p["phaseType"]: p for p in down.get("phases", [])}
    first = down["phases"][0]["phaseType"] if down.get("phases") else None
    assert first == "INITIALIZED", f"downstream build's first phase is {first!r}"
    assert "SUBMITTED" in phases, f"downstream phases {sorted(phases)!r} hold no SUBMITTED"
    submitted = phases["SUBMITTED"]["startTime"]
    assert submitted >= up["endTime"], (
        f"downstream was submitted at {submitted!r}, before upstream ended at {up['endTime']!r}")

    expected = {"upstream": "compile", "downstream": "package"}
    for name, build in (("upstream", up), ("downstream", down)):
        exported = {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables", [])}
        assert exported == {"GRAPH_STAGE": expected[name], "CODEBUILD_BATCH_BUILD_IDENTIFIER": name}, (
            f"{name} build exported {exported!r}")



if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
