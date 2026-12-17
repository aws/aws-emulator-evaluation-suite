"""policy-scoped-to-one-project-name-refuses-update-of-another-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-scoped-to-one-project-name-refuses-update-of-another-rejected"
GROUP = "authorization"
SERVICES = ["codebuild", "iam"]

_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo scoped\n"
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


def _make_role(ctx, iam, prefix, principal, inline):
    """A tagged role trusting ``principal`` with one inline policy; its deletion is registered."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(inline))
    return name, arn


def _with_backoff(call, retry_code, what):
    """Retry ``call`` while it answers ``retry_code`` (IAM propagation), at most 10 attempts."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
            time.sleep(min(2.0 * 1.5**attempt, 10.0))


def _create_project(ctx, cb, role_arn, description):
    name = ctx.unique_name("sim2real-xsvc-cbscope-")
    project = _with_backoff(
        lambda: cb.create_project(
            name=name,
            description=description,
            source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={
                "type": "LINUX_CONTAINER",
                "image": _IMAGE,
                "computeType": "BUILD_GENERAL1_SMALL",
                "privilegedMode": False,
            },
            serviceRole=role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )["project"],
        "InvalidInputException",
        "CreateProject with a newly created service role",
    )
    ctx.on_cleanup(_teardown(lambda n=name: cb.delete_project(name=n), "ResourceNotFoundException"))
    return name, project["arn"]


def _description(cb, name):
    found = cb.batch_get_projects(names=[name])["projects"]
    assert len(found) == 1, f"BatchGetProjects for {name!r} returned {len(found)} projects"
    return found[0].get("description")


def _refusal(fn):
    """``(code, message)`` of a refused call; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity policy naming one project's ARN, which carries the project name, authorizes
    UpdateProject on that project only: the same call on a second project is AccessDenied and
    leaves its description untouched.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/auth-and-access-control-iam-identity-based-access-control.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    _, service_arn = _make_role(
        ctx, iam, "sim2real-xsvc-cbsvc-", {"Service": "codebuild.amazonaws.com"},
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/codebuild/sim2real-*",
        }]},
    )
    allowed, allowed_arn = _create_project(ctx, cb, service_arn, "allowed original")
    other, other_arn = _create_project(ctx, cb, service_arn, "other original")

    for name, arn in ((allowed, allowed_arn), (other, other_arn)):
        assert arn.split(":", 5)[5] == f"project/{name}", (
            f"project ARN {arn!r} does not end in the resource path project/{name}"
        )

    caller_name, caller_arn = _make_role(
        ctx, iam, "sim2real-xsvc-cbcaller-", {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["codebuild:UpdateProject"],
            "Resource": allowed_arn,
        }]},
    )
    session_name = "scoped-caller"
    assumed = _with_backoff(
        lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName=session_name),
        "AccessDenied",
        "AssumeRole on the newly created caller role",
    )
    creds = assumed["Credentials"]
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert session_arn.endswith(f":assumed-role/{caller_name}/{session_name}"), session_arn
    scoped = ctx.client("codebuild", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    updated = _with_backoff(
        lambda: scoped.update_project(name=allowed, description="allowed changed")["project"],
        "AccessDeniedException",
        "UpdateProject on the project the policy names",
    )
    assert updated["description"] == "allowed changed", updated.get("description")
    assert _description(cb, allowed) == "allowed changed", (
        f"the permitted update did not persist: {_description(cb, allowed)!r}"
    )

    code, message = _refusal(
        lambda: scoped.update_project(name=other, description="other changed"))
    assert code == "AccessDeniedException", (
        f"UpdateProject on the unnamed project answered {code!r}, expected AccessDeniedException"
    )
    verdict = "because no identity-based policy allows the codebuild:UpdateProject action"
    assert message.startswith("User: ") and message.endswith(verdict), (
        f"the unnamed project's refusal reads {message!r}; expected 'User: <session>' "
        f"ending {verdict!r}"
    )
    assert " is not authorized to perform: codebuild:UpdateProject on resource: " in message, (
        f"the refusal does not name codebuild:UpdateProject on a resource: {message!r}"
    )
    assert _description(cb, other) == "other original", (
        f"a refused update changed the other project: {_description(cb, other)!r}"
    )

    again = scoped.update_project(name=allowed, description="allowed again")["project"]
    assert again["description"] == "allowed again", again.get("description")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
