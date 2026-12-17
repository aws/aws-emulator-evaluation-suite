"""create-project-short-sha256-digest-image-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-project-short-sha256-digest-image-rejected"
GROUP = "validation"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo ok\n"
_CHARSET_MESSAGE = (
    "Invalid characters found in the image name. Only alphanumeric characters, hyphens,"
    " underscores, colons, periods, forward slashes, the at symbols and number signs are supported"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "codebuild.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _project_args(name: str, role_arn: str, artifacts: dict) -> dict:
    return {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        "artifacts": artifacts,
        "environment": {
            "type": "LINUX_CONTAINER",
            "image": _IMAGE,
            "computeType": "BUILD_GENERAL1_SMALL",
        },
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": CHECK}],
    }


def _create_with_role_retry(cb, args: dict) -> dict:
    """CreateProject, retried while a new role is not yet assumable by CodeBuild."""
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateProject accepts an image named by <repository>@sha256:<64 hex digits> and refuses
    one whose digest is a digit short, creating no project for it.
    """
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    role = ctx.unique_name("sim2real-cbimg-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>"
    )

    digest_ok = "sim2real/cbimg@sha256:" + "0" * 64
    good = ctx.unique_name("sim2real-cbimg-ok-")
    args = _project_args(good, role_arn, {"type": "NO_ARTIFACTS"})
    args["environment"]["image"] = digest_ok
    _create_with_role_retry(cb, args)
    ctx.on_cleanup(
        _teardown(lambda: cb.delete_project(name=good), "ResourceNotFoundException")
    )

    # One hex digit short of a sha256 digest: the only difference from the accepted image.
    digest_short = "sim2real/cbimg@sha256:" + "0" * 63
    bad = ctx.unique_name("sim2real-cbimg-no-")
    ctx.on_cleanup(
        _teardown(lambda: cb.delete_project(name=bad), "ResourceNotFoundException")
    )
    args = _project_args(bad, role_arn, {"type": "NO_ARTIFACTS"})
    args["environment"]["image"] = digest_short
    got = _refusal(lambda: cb.create_project(**args))
    assert got == ("InvalidInputException", _CHARSET_MESSAGE), (
        f"an image with a 63-digit sha256 digest was answered {got!r}"
    )

    seen = cb.batch_get_projects(names=[bad, good])
    assert seen["projectsNotFound"] == [bad], (
        f"projectsNotFound={seen['projectsNotFound']!r}, expected only the refused name"
    )
    images = [(p["name"], p["environment"]["image"]) for p in seen["projects"]]
    assert images == [(good, digest_ok)], (
        f"projects read back as {images!r}, expected only the control with its digest image"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
