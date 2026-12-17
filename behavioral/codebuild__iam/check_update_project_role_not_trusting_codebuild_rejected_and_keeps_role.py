"""update-project-role-not-trusting-codebuild-rejected-and-keeps-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-project-role-not-trusting-codebuild-rejected-and-keeps-role"
GROUP = "service-role"
SERVICES = ["codebuild", "iam"]

_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo trust\n"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role_name):
    for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
    iam.delete_role(RoleName=role_name)


def _role(ctx, iam, service):
    """A tagged role trusting only ``service``, allowed to write build logs."""
    name = ctx.unique_name("sim2real-xsvc-cbtrust-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": service},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="build-logs",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/codebuild/sim2real-*",
        }]}),
    )
    return arn


def _until_role_accepted(call, what, retry_code="InvalidInputException"):
    """CodeBuild refuses a role it cannot yet assume; retry that one refusal, at most 10 attempts."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
            time.sleep(min(2.0 * 1.5**attempt, 10.0))


def _refusal(fn):
    """``(code, message)`` of a refused call; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _role_of(cb, name):
    found = cb.batch_get_projects(names=[name])["projects"]
    assert len(found) == 1, f"BatchGetProjects for {name!r} returned {len(found)} projects"
    return found[0]["serviceRole"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProject refuses a replacement service role whose trust policy names another service,
    because CodeBuild cannot assume it, and the project keeps its role; a role trusting CodeBuild
    is then accepted by the same update.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/setting-up-service-role.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")

    # The foreign role is created first: once CodeBuild accepts the roles created after it,
    # its own refusal cannot be a role that has not propagated yet.
    foreign = _role(ctx, iam, "lambda.amazonaws.com")
    original = _role(ctx, iam, "codebuild.amazonaws.com")
    replacement = _role(ctx, iam, "codebuild.amazonaws.com")

    name = ctx.unique_name("sim2real-xsvc-cbtrust-")
    _until_role_accepted(
        lambda: cb.create_project(
            name=name,
            source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={
                "type": "LINUX_CONTAINER",
                "image": _IMAGE,
                "computeType": "BUILD_GENERAL1_SMALL",
                "privilegedMode": False,
            },
            serviceRole=original,
            tags=[{"key": "sim2real", "value": CHECK}],
        ),
        "CreateProject with a role trusting CodeBuild",
    )
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    assert _role_of(cb, name) == original, _role_of(cb, name)

    # The replacement, the newest role, is accepted before the refusal is graded, so every
    # role created earlier, the foreign one included, is visible to CodeBuild.
    moved = _until_role_accepted(
        lambda: cb.update_project(name=name, serviceRole=replacement)["project"],
        "UpdateProject to a role trusting CodeBuild",
    )
    assert moved["serviceRole"] == replacement, moved["serviceRole"]
    assert _role_of(cb, name) == replacement, _role_of(cb, name)

    untrusted = (
        "InvalidInputException",
        "CodeBuild is not authorized to perform: sts:AssumeRole on service role. Please verify "
        "that: 1) The provided service role exists, 2) The role name is case-sensitive and "
        "matches exactly, and 3) The role has the necessary trust policy configured.",
    )
    for attempt in range(4):
        got = _refusal(lambda: cb.update_project(name=name, serviceRole=foreign))
        assert got == untrusted, f"attempt {attempt + 1} of the foreign-role update: {got!r}"
        assert _role_of(cb, name) == replacement, (
            f"a refused update moved the project to {_role_of(cb, name)!r}"
        )
        if attempt < 3:
            # settle-window: the same refusal over about 15 s rules out a propagation delay.
            time.sleep(5.0)

    back = cb.update_project(name=name, serviceRole=original)["project"]
    assert back["serviceRole"] == original, back["serviceRole"]
    assert _role_of(cb, name) == original, _role_of(cb, name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
