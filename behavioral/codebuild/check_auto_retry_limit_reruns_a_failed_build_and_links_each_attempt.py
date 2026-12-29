"""auto-retry-limit-reruns-a-failed-build-and-links-each-attempt."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-retry-limit-reruns-a-failed-build-and-links-each-attempt"
GROUP = "lifecycle"
SERVICES = ["codebuild"]

_FINAL = {"SUCCEEDED", "FAILED", "FAULT", "STOPPED", "TIMED_OUT"}
_FAILING = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo attempt\n      - exit 3\n"
_UUID = r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_PASSING = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo attempt\n      - test 1 -eq 1\n"


def _window(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _tolerating(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run_undo


def _role(ctx, iam, project: str) -> str:
    """A service role whose only grant is retrying and reading builds of the one project."""
    name = ctx.unique_name("sim2real-cbretry-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerating(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["codebuild:RetryBuild", "codebuild:BatchGetBuilds"],
        "Resource": f"arn:aws:codebuild:{ctx.region}:{ctx.account}:project/{project}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="retry-own-builds",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_tolerating(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="retry-own-builds"),
        "NoSuchEntity"))
    return arn


def _project(ctx, cb, name: str, role_arn: str) -> None:
    """A failing NO_SOURCE project; creation waits until CodeBuild may assume the new role."""
    for attempt in range(10):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": _FAILING},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                             "image": "aws/codebuild/amazonlinux-x86_64-standard:5.0",
                             "privilegedMode": False},
                serviceRole=role_arn,
                timeoutInMinutes=10,
                autoRetryLimit=1,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_tolerating(lambda n=name: cb.delete_project(name=n),
                               "ResourceNotFoundException"))


def _get(cb, build_id: str) -> dict:
    found = cb.batch_get_builds(ids=[build_id])["builds"]
    assert len(found) == 1, f"BatchGetBuilds returned {len(found)} builds for one id"
    return found[0]


def _until(ctx, cb, build_id: str, ready, wanted: float = 600.0) -> dict:
    deadline = time.monotonic() + _window(ctx, wanted)
    while True:
        build = _get(cb, build_id)
        if ready(build):
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build in state {build['buildStatus']!r} never met the wait")
        time.sleep(2)


def _complete(build: dict) -> bool:
    return build["buildStatus"] in _FINAL and bool(build.get("buildComplete"))


def _remove_build(ctx, cb, build_id: str):
    def run_undo() -> None:
        try:
            cb.stop_build(id=build_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException",
                                                     "ResourceNotFoundException"):
                raise
        _until(ctx, cb, build_id, _complete, 300.0)
        out = cb.batch_delete_builds(ids=[build_id])
        assert not out.get("buildsNotDeleted"), f"build not deleted: {out['buildsNotDeleted']!r}"
    return run_undo


def _id_of(build_arn: str) -> str:
    resource = build_arn.split(":", 5)[5]
    assert resource.startswith("build/"), f"{build_arn!r} is not a build ARN"
    return resource[len("build/"):]


def _id_shape(project: str, build_id: str) -> None:
    """A build id is the project name and a UUID joined by a colon."""
    assert re.fullmatch(rf"{re.escape(project)}:{_UUID}", build_id), (
        f"build id of length {len(build_id)} is not <project>:<uuid>"
    )


def _arn_shape(ctx, project: str, build_arn: str, what: str) -> None:
    """A build ARN names this Region, this account and the project's build."""
    pattern = (rf"arn:aws:codebuild:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
               rf"build/{re.escape(project)}:{_UUID}")
    assert re.fullmatch(pattern, build_arn), (
        f"{what} is not arn:aws:codebuild:<region>:<account>:build/<project>:<uuid>"
    )


def _listed(cb, project: str) -> set:
    ids, token = set(), None
    while True:
        page = cb.list_builds_for_project(projectName=project, **({"nextToken": token} if token else {}))
        ids.update(page["ids"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A failed build of a project with an auto-retry limit of 1 is retried once, each attempt
    naming the other in autoRetryConfig, and the retry ends the chain; a passing build is not.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_AutoRetryConfig.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    project = ctx.unique_name("sim2real-cbretry-")
    _project(ctx, cb, project, _role(ctx, iam, project))

    initial = cb.start_build(projectName=project)["build"]
    ctx.on_cleanup(_remove_build(ctx, cb, initial["id"]))
    _id_shape(project, initial["id"])
    passing = cb.start_build(projectName=project, buildspecOverride=_PASSING)["build"]
    ctx.on_cleanup(_remove_build(ctx, cb, passing["id"]))
    _id_shape(project, passing["id"])
    assert passing["id"] != initial["id"], "two StartBuild calls returned one build id"

    ended = _until(ctx, cb, initial["id"], _complete)
    assert ended["buildStatus"] == "FAILED", f"the failing build ended {ended['buildStatus']!r}"
    try:
        first = _until(ctx, cb, initial["id"],
                       lambda b: b.get("autoRetryConfig", {}).get("nextAutoRetry"), 180.0)
    except AssertionError:
        raise AssertionError(
            f"the failed build never named a retry; autoRetryConfig {ended.get('autoRetryConfig')!r}"
        ) from None
    retry_id = _id_of(first["autoRetryConfig"]["nextAutoRetry"])
    ctx.on_cleanup(_remove_build(ctx, cb, retry_id))
    _arn_shape(ctx, project, first["autoRetryConfig"]["nextAutoRetry"], "nextAutoRetry")
    assert first["arn"] == f"arn:aws:codebuild:{ctx.region}:{ctx.account}:build/{initial['id']}", (
        "the initial build's arn does not name its own id in this Region and account"
    )
    assert retry_id not in (initial["id"], passing["id"]), "the retry reuses an earlier build id"
    cfg1 = first["autoRetryConfig"]
    assert (cfg1.get("autoRetryLimit"), cfg1.get("autoRetryNumber")) == (1, 0), (
        f"the initial build's autoRetryConfig is {cfg1!r}; expected limit 1 and number 0"
    )
    assert "previousAutoRetry" not in cfg1, f"the initial build names a predecessor: {cfg1!r}"

    second = _until(ctx, cb, retry_id, _complete)
    assert second["buildStatus"] == "FAILED", f"the retried build ended {second['buildStatus']!r}"
    cfg2 = second.get("autoRetryConfig", {})
    assert (cfg2.get("autoRetryLimit"), cfg2.get("autoRetryNumber")) == (1, 1), (
        f"the retry's autoRetryConfig is {cfg2!r}; expected limit 1 and number 1"
    )
    assert cfg2.get("previousAutoRetry") == first["arn"], (
        "the retry's previousAutoRetry does not name the initial build's ARN"
    )
    assert "nextAutoRetry" not in cfg2, f"the retry at the limit names a further retry: {cfg2!r}"

    ok = _until(ctx, cb, passing["id"], _complete)
    assert ok["buildStatus"] == "SUCCEEDED", f"the passing build ended {ok['buildStatus']!r}"
    assert "nextAutoRetry" not in ok.get("autoRetryConfig", {}), (
        f"a succeeded build names a retry: {ok.get('autoRetryConfig')!r}"
    )

    builds = _listed(cb, project)
    want = {initial["id"], passing["id"], retry_id}
    assert builds == want, f"the project lists {len(builds)} builds; expected exactly 3"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
