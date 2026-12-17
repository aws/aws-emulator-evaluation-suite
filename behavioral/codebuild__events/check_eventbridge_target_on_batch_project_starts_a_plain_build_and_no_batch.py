"""eventbridge-target-on-batch-project-starts-a-plain-build-and-no-batch."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'eventbridge-target-on-batch-project-starts-a-plain-build-and-no-batch'
GROUP = 'event-propagation'
SERVICES = ['codebuild', 'events']

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, label: str, principal: str, statements: list) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="scoped",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="scoped"), "NoSuchEntity"))
    return arn


def _buildspec() -> str:
    spec = {
        "version": 0.2,
        "batch": {"fast-fail": False,
                  "build-list": [{"identifier": "only", "ignore-failure": False}]},
        "phases": {"build": {"commands": ['echo "batch-capable project build"']}},
    }
    return json.dumps(spec)


def _bounded_cap(ctx, wanted: float, margin: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _wait_build(cb, build_id: str, cap: float) -> dict:
    deadline = time.monotonic() + cap
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _TERMINAL:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build stayed {build['buildStatus']!r} for {cap:.0f}s")
        time.sleep(2)


def _wait_batch(cb, batch_id: str, cap: float) -> dict:
    deadline = time.monotonic() + cap
    while True:
        batch = cb.batch_get_build_batches(ids=[batch_id])["buildBatches"][0]
        if batch["buildBatchStatus"] in _TERMINAL:
            return batch
        if time.monotonic() > deadline:
            raise AssertionError(f"batch stayed {batch['buildBatchStatus']!r} for {cap:.0f}s")
        time.sleep(2)


def _settle_builds(cb, project: str) -> None:
    """Stop every build of the project still running and wait until each is terminal."""
    ids = [i for page in cb.get_paginator("list_builds_for_project").paginate(projectName=project)
           for i in page["ids"]]
    for build_id in ids:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] == "IN_PROGRESS":
            cb.stop_build(id=build_id)
        _wait_build(cb, build_id, 45)


def _settle_batch(cb, batch_id: str) -> None:
    batch = cb.batch_get_build_batches(ids=[batch_id])["buildBatches"][0]
    if batch["buildBatchStatus"] == "IN_PROGRESS":
        cb.stop_build_batch(id=batch_id)
    _wait_batch(cb, batch_id, 45)


def _batches(cb, project: str) -> list:
    return [i for page in cb.get_paginator("list_build_batches_for_project").paginate(
        projectName=project) for i in page["ids"]]


def _create_project(cb, name, role_arn, batch_role_arn) -> dict:
    """Create the batch-configured project, retrying while the new roles are not yet assumable."""
    for attempt in range(8):
        try:
            return cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": _buildspec()},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                             "image": _IMAGE},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
                buildBatchConfig={"serviceRole": batch_role_arn,
                                  "restrictions": {"maximumBuildsAllowed": 2,
                                                   "computeTypesAllowed": ["BUILD_GENERAL1_SMALL"]}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )["project"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An EventBridge rule targeting a batch-configured project starts a plain build and never a
    batch build, while StartBuildBatch on the same project does start a batch.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/batch-build.html
    """
    cb = ctx.client("codebuild")
    events = ctx.client("events")
    iam = ctx.client("iam")
    project = ctx.unique_name("sim2real-xsvc-cbev-")[:150]

    build_role = _make_role(ctx, iam, "cbev-build", "codebuild.amazonaws.com", [])
    part = build_role.split(":")[1]
    project_arn = f"arn:{part}:codebuild:{ctx.region}:{ctx.account}:project/{project}"
    batch_role = _make_role(ctx, iam, "cbev-batch", "codebuild.amazonaws.com", [
        {"Effect": "Allow", "Action": ["codebuild:StartBuild", "codebuild:StopBuild",
                                       "codebuild:RetryBuild"], "Resource": project_arn}])
    rule_role = _make_role(ctx, iam, "cbev-rule", "events.amazonaws.com", [
        {"Effect": "Allow", "Action": "codebuild:StartBuild", "Resource": project_arn}])

    created = _create_project(cb, project, build_role, batch_role)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))
    assert created["arn"] == project_arn, f"project ARN {created['arn']!r}, expected {project_arn!r}"
    ctx.on_cleanup(lambda: _settle_builds(cb, project))

    bus = ctx.unique_name("sim2real-xsvc-cbev-bus-")[:256]
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    token = ctx.unique_name("tok-")
    rule = ctx.unique_name("sim2real-xsvc-cbev-rule-")[:64]
    events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                    EventPattern=json.dumps({"source": ["sim2real.probe"],
                                             "detail": {"token": [token]}}),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    put = events.put_targets(Rule=rule, EventBusName=bus,
                             Targets=[{"Id": "project", "Arn": project_arn, "RoleArn": rule_role}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus,
                                                           Ids=["project"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"

    sent = events.put_events(Entries=[{"Source": "sim2real.probe", "DetailType": "probe",
                                       "Detail": json.dumps({"token": token}),
                                       "EventBusName": bus}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"

    cap = _bounded_cap(ctx, 300.0, 240)
    deadline = time.monotonic() + cap
    while True:
        event_builds = [i for page in cb.get_paginator("list_builds_for_project").paginate(
            projectName=project) for i in page["ids"]]
        if event_builds:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the event started no build of the project within {cap:.0f}s")
        time.sleep(2)
    assert len(event_builds) == 1, (
        f"one event to one target started builds {event_builds!r}, expected exactly one"
    )
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", event_builds[0]), (
        f"the event-started build has id {event_builds[0]!r}, expected '<project>:<uuid>'"
    )

    for build_id in event_builds:
        build = _wait_build(cb, build_id, _bounded_cap(ctx, 600.0, 200))
        assert build["buildStatus"] == "SUCCEEDED", (
            f"the event-started build ended {build['buildStatus']!r}, expected SUCCEEDED"
        )
        assert not build.get("buildBatchArn"), (
            f"the event-started build belongs to batch {build.get('buildBatchArn')!r}"
        )
    from_event = _batches(cb, project)
    assert from_event == [], f"the event started {len(from_event)} build batch(es), expected none"

    batch_id = cb.start_build_batch(projectName=project)["buildBatch"]["id"]
    ctx.on_cleanup(lambda bid=batch_id: _settle_batch(cb, bid))
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", batch_id), (
        f"StartBuildBatch returned id {batch_id!r}, expected '<project>:<uuid>'"
    )
    batch = _wait_batch(cb, batch_id, _bounded_cap(ctx, 900.0, 120))
    assert batch["buildBatchStatus"] == "SUCCEEDED", (
        f"the direct batch ended {batch['buildBatchStatus']!r}, expected SUCCEEDED"
    )
    listed = _batches(cb, project)
    assert listed == [batch_id], f"the project lists batches {listed!r}, expected only the direct one"
    batch_arn = batch["arn"]
    after = [i for page in cb.get_paginator("list_builds_for_project").paginate(
        projectName=project) for i in page["ids"]]
    member_ids = sorted(set(after) - set(event_builds))
    assert member_ids, f"the direct batch added no build to the project: {after!r}"
    for member in cb.batch_get_builds(ids=member_ids)["builds"]:
        assert member.get("buildBatchArn") == batch_arn, (
            f"a batch member build carries batch {member.get('buildBatchArn')!r}, expected the batch's ARN"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
