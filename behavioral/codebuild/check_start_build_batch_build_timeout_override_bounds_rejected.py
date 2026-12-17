"""start-build-batch-build-timeout-override-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'start-build-batch-build-timeout-override-bounds-rejected'
GROUP = 'build-batch'
SERVICES = ['codebuild']

_TASK = "solo"
_SPEC = (
    "version: 0.2\n"
    "phases:\n"
    "  build:\n"
    "    commands:\n"
    "      - printf 'timeout override bound\\n'\n"
    "batch:\n"
    "  build-list:\n"
    f"    - identifier: {_TASK}\n"
)
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the start was expected to be refused, but it succeeded: {result!r}")


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 30))


def _service_role(ctx, iam, name: str, project_arn: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    # A batch's role starts, stops and retries the builds of its own project.
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["codebuild:StartBuild", "codebuild:StopBuild", "codebuild:RetryBuild",
                                  "codebuild:BatchGetBuilds"],
                       "Resource": project_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="batch-builds", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-builds"),
                             "NoSuchEntity"))
    return arn


def _create_project(cb, name: str, role_arn: str) -> None:
    """Create the project, retrying only while CodeBuild cannot yet assume the new role."""
    delay = 2.0
    for attempt in range(10):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": _SPEC},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                             "image": "aws/codebuild/amazonlinux2-x86_64-standard:5.0"},
                serviceRole=role_arn,
                buildBatchConfig={"serviceRole": role_arn, "timeoutInMins": 30},
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"]["Message"]
            if exc.response["Error"]["Code"] != "InvalidInputException" or "sts:AssumeRole" not in msg:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)


def _batch(cb, batch_id: str) -> dict:
    found = cb.batch_get_build_batches(ids=[batch_id])["buildBatches"]
    assert len(found) == 1, f"BatchGetBuildBatches returned {len(found)} batches for one started id"
    return found[0]


def _settle(cb, batch_id: str, budget_s: float) -> dict:
    """Poll the batch until it reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        batch = _batch(cb, batch_id)
        if batch["buildBatchStatus"] in _TERMINAL:
            return batch
        if time.monotonic() > deadline:
            raise AssertionError(f"batch still {batch['buildBatchStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _end_batch(cb, batch_id: str) -> None:
    """Stop a batch still running, wait until it is terminal, then delete it with its builds."""
    batch = _batch(cb, batch_id)
    if batch["buildBatchStatus"] not in _TERMINAL:
        cb.stop_build_batch(id=batch_id)
    _settle(cb, batch_id, 120)
    cb.delete_build_batch(id=batch_id)


def _builds_of(cb, project: str, batch_arn: str) -> list[dict]:
    """The project's builds that belong to the batch ``batch_arn``."""
    ids = [i for page in cb.get_paginator("list_builds_for_project").paginate(projectName=project)
           for i in page["ids"]]
    builds = cb.batch_get_builds(ids=ids)["builds"] if ids else []
    return [b for b in builds if b.get("buildBatchArn") == batch_arn]


def _start(ctx, cb, project: str, minutes: int) -> str:
    batch_id = cb.start_build_batch(projectName=project, buildTimeoutInMinutesOverride=minutes)[
        "buildBatch"]["id"]
    ctx.on_cleanup(_teardown(lambda bid=batch_id: _end_batch(cb, bid), "ResourceNotFoundException"))
    return batch_id


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartBuildBatch refuses a build timeout override below 5 or above 480 minutes, 2160 included,
    and starts no batch; 5 and 480 are accepted and each batch's build runs under that timeout.
    """
    cb = ctx.client("codebuild")
    # Sent unvalidated so the out-of-range values reach the service rather than stop in the SDK.
    raw = ctx.client("codebuild", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-cbbt-")
    project_arn = f"arn:aws:codebuild:{ctx.region}:{ctx.account}:project/{name}"

    role_arn = _service_role(ctx, iam, name, project_arn)
    _create_project(cb, name, role_arn)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    # The service caps a batch's build timeout override at 480 minutes, below the 2160 that a
    # single build's timeout allows, and refuses 2160 too.
    bounds = {4: "greater than or equal to 5", 481: "less than or equal to 480",
              2160: "less than or equal to 480"}
    for minutes, bound in bounds.items():
        expected = ("InvalidInputException",
                    f"1 validation error detected: Value '{minutes}' at 'buildTimeoutInMinutesOverride' "
                    f"failed to satisfy constraint: Member must have value {bound}")
        got = _refusal(lambda m=minutes: raw.start_build_batch(projectName=name,
                                                               buildTimeoutInMinutesOverride=m))
        assert got == expected, f"a {minutes}-minute build timeout override was refused with {got!r}"
    listed = cb.list_build_batches_for_project(projectName=name)["ids"]
    assert listed == [], f"the refused starts left batches behind: {listed!r}"

    started = {minutes: _start(ctx, cb, name, minutes) for minutes in (5, 480)}
    for minutes, batch_id in started.items():
        batch = _settle(cb, batch_id, _wait_s(ctx, 600))
        assert batch["buildTimeoutInMinutes"] == minutes, (
            f"the batch started with a {minutes}-minute override reports {batch['buildTimeoutInMinutes']!r}"
        )
        assert batch["buildBatchStatus"] == "SUCCEEDED", (
            f"the {minutes}-minute batch ended {batch['buildBatchStatus']!r}: {batch.get('phases')!r}"
        )
        groups = [g for g in batch.get("buildGroups", []) if g.get("identifier") == _TASK]
        assert len(groups) == 1, f"expected one {_TASK!r} build group, got {batch.get('buildGroups')!r}"
        task_arn = groups[0]["currentBuildSummary"]["arn"]
        builds = _builds_of(cb, name, batch["arn"])
        task = [b for b in builds if b["arn"] == task_arn]
        assert len(task) == 1, f"the {_TASK!r} build is not among the batch's {len(builds)} builds"
        assert task[0]["timeoutInMinutes"] == minutes, (
            f"the {_TASK!r} build of the {minutes}-minute batch ran with {task[0]['timeoutInMinutes']!r}"
        )
        assert task[0]["buildStatus"] == "SUCCEEDED", f"the build ended {task[0]['buildStatus']!r}"

    listed = set(cb.list_build_batches_for_project(projectName=name)["ids"])
    assert listed == set(started.values()), (
        f"the project lists {len(listed)} batches, expected exactly the {len(started)} accepted ones"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
