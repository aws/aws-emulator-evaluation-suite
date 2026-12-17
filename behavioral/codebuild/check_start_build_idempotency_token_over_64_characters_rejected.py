"""start-build-idempotency-token-over-64-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-idempotency-token-over-64-characters-rejected"
GROUP = "idempotency"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_SPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo token-bound-build\n"
_NO_LOGS = {"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}}


def _refusal(call):
    """``(code, message)`` of the refusal ``call`` gets; a success raises with what came back."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _tolerant(undo, *codes):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _budget_s(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60))


def _project(cb, args):
    """CreateProject with a bounded backoff while the new role's trust propagates."""
    wait = 2.0
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err.get("Message", ""):
                raise
            time.sleep(wait)
            wait = min(wait * 2, 10.0)
    raise AssertionError("unreachable")


def _builds_of(cb, name):
    ids = []
    for page in cb.get_paginator("list_builds_for_project").paginate(projectName=name):
        ids.extend(page["ids"])
    return ids


def _finished(cb, ctx, build_id):
    wait = 2.0
    stop_at = time.monotonic() + _budget_s(ctx, 600.0)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] != "IN_PROGRESS":
            return build
        if time.monotonic() > stop_at:
            raise AssertionError(f"build still in phase {build.get('currentPhase')!r} at the deadline")
        time.sleep(wait)
        wait = min(wait * 1.5, 8.0)


def _stop(cb, ctx, build_id):
    def go():
        try:
            cb.stop_build(id=build_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
        _finished(cb, ctx, build_id)

    return go


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBuild refuses an idempotencyToken of 65 characters and starts nothing, accepts one of
    exactly 64, and a repeat with that token returns the same build instead of starting a second.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cbtok-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "codebuild-idempotency-token"}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerant(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-cbtok-")
    _project(cb, {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _SPEC},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 5,
        "logsConfig": _NO_LOGS,
        "tags": [{"key": "sim2real", "value": "codebuild-idempotency-token"}],
    })
    ctx.on_cleanup(_tolerant(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    stem = ctx.unique_name("tok")
    at_limit = (stem * 8)[:64]
    over_limit = at_limit + "x"

    got = _refusal(lambda: cb.start_build(projectName=name, idempotencyToken=over_limit))
    want = ("InvalidInputException", "Max idempotency token length is 64")
    assert got == want, f"a 65-character token gave {got!r}, expected {want!r}"
    assert _builds_of(cb, name) == [], "the refused StartBuild still left a build on the project"

    first = cb.start_build(projectName=name, idempotencyToken=at_limit)["build"]["id"]
    ctx.on_cleanup(_stop(cb, ctx, first))
    repeat = cb.start_build(projectName=name, idempotencyToken=at_limit)["build"]["id"]
    if repeat != first:
        ctx.on_cleanup(_stop(cb, ctx, repeat))
    assert repeat == first, "repeating StartBuild with the same 64-character token started a different build"

    build = _finished(cb, ctx, first)
    assert build["buildStatus"] == "SUCCEEDED", f"the token-bound build ended {build['buildStatus']!r}"
    ids = _builds_of(cb, name)
    assert ids == [first], f"the project lists {len(ids)} builds, expected the single token-bound build"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
