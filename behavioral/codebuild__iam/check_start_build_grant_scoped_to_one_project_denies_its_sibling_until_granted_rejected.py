"""start-build-grant-scoped-to-one-project-denies-its-sibling-until-granted-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-grant-scoped-to-one-project-denies-its-sibling-until-granted-rejected"
GROUP = "identity-policy"
SERVICES = ["codebuild", "iam"]

_LABEL = "codebuild-startbuild-scope"
_IMAGE = "aws/codebuild/standard:7.0"
_SPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo scoped\n"


def _guard(undo, *gone_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _make_role(ctx, iam, prefix: str, principal: dict) -> str:
    role = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: _drop_role(iam, role), "NoSuchEntity"))
    return arn


def _start_grant(project_arns: list) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "codebuild:StartBuild",
                       "Resource": project_arns}],
    })


def _halt_build(cb, build_id: str) -> None:
    """Stop the build if it is still running, then wait until CodeBuild reports it complete."""
    if not cb.batch_get_builds(ids=[build_id])["builds"][0].get("buildComplete"):
        try:
            cb.stop_build(id=build_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
    deadline = time.monotonic() + 45
    while True:
        if cb.batch_get_builds(ids=[build_id])["builds"][0].get("buildComplete"):
            return
        if time.monotonic() > deadline:
            raise AssertionError("build did not reach a complete state within 45 s of StopBuild")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected StartBuild to be refused, it started {got['build']['id']!r}")


def _start_when_allowed(ctx, caller, admin_cb, project: str) -> str:
    """StartBuild as ``caller``, waiting out IAM propagation of a fresh grant."""
    for attempt in range(10):
        try:
            build_id = caller.start_build(projectName=project)["build"]["id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda b=build_id: _halt_build(admin_cb, b))
        return build_id
    raise AssertionError("unreachable")


def _builds_of(cb, project: str) -> list:
    ids: list = []
    for page in cb.get_paginator("list_builds_for_project").paginate(projectName=project):
        ids.extend(page["ids"])
    return ids


def _listed(cb, project: str, want: list) -> list:
    """ListBuildsForProject polled until it equals ``want``, else its last answer."""
    deadline = time.monotonic() + 60
    while True:
        ids = _builds_of(cb, project)
        if ids == want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _wait_complete(cb, build_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build.get("buildComplete"):
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build.get('currentPhase')!r} after {budget_s:.0f} s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity policy granting codebuild:StartBuild on one project ARN refuses StartBuild on a
    sibling project with AccessDeniedException and starts nothing there, until it names it too.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    cb = ctx.client("codebuild")

    service_role = _make_role(ctx, iam, "sim2real-xsvc-cbscope-svc-",
                              {"Service": "codebuild.amazonaws.com"})
    projects = {}
    for label in ("granted", "sibling"):
        name = ctx.unique_name(f"sim2real-xsvc-cbscope-{label}-")
        for attempt in range(10):
            try:
                projects[label] = cb.create_project(
                    name=name,
                    source={"type": "NO_SOURCE", "buildspec": _SPEC},
                    artifacts={"type": "NO_ARTIFACTS"},
                    environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                                 "computeType": "BUILD_GENERAL1_SMALL"},
                    serviceRole=service_role,
                    logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                                "s3Logs": {"status": "DISABLED"}},
                    timeoutInMinutes=5,
                    tags=[{"key": "sim2real", "value": _LABEL}],
                )["project"]
                break
            except ClientError as exc:
                # A just-created service role can be refused as not assumable until IAM propagates.
                if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_guard(lambda n=name: cb.delete_project(name=n), "ResourceNotFoundException"))
    granted, sibling = projects["granted"], projects["sibling"]

    caller_arn = _make_role(ctx, iam, "sim2real-xsvc-cbscope-caller-",
                            {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    caller_role = caller_arn.rsplit("/", 1)[1]
    iam.put_role_policy(RoleName=caller_role, PolicyName="start-one",
                        PolicyDocument=_start_grant([granted["arn"]]))

    session = "scoped-caller"
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=caller_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    caller = ctx.client("codebuild", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    control_id = _start_when_allowed(ctx, caller, cb, granted["name"])
    listed = _listed(cb, granted["name"], [control_id])
    assert listed == [control_id], (
        f"the granted project should list exactly the control build; got {listed!r}"
    )

    got = _refusal(lambda: caller.start_build(projectName=sibling["name"]))
    assumed = f"arn:aws:sts::{ctx.account}:assumed-role/{caller_role}/{session}"
    assert got == ("AccessDeniedException", (
        f"User: {assumed} is not authorized to perform: codebuild:StartBuild on resource: "
        f"{sibling['arn']} because no identity-based policy allows the codebuild:StartBuild action"
    )), f"StartBuild on the ungranted sibling answered {got!r}"
    stray = _builds_of(cb, sibling["name"])
    assert stray == [], f"the refused StartBuild must start nothing, the sibling lists {stray!r}"

    iam.put_role_policy(RoleName=caller_role, PolicyName="start-one",
                        PolicyDocument=_start_grant([granted["arn"], sibling["arn"]]))
    restored_id = _start_when_allowed(ctx, caller, cb, sibling["name"])
    listed = _listed(cb, sibling["name"], [restored_id])
    assert listed == [restored_id], (
        f"once granted, the sibling should list exactly the new build; got {listed!r}"
    )

    for build_id in (control_id, restored_id):
        build = _wait_complete(cb, build_id, min(600.0, (ctx.time_left() or 900.0) - 120))
        assert build["buildStatus"] == "SUCCEEDED", (
            f"an echo-only build should succeed, got {build['buildStatus']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
