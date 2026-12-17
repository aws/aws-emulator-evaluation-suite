"""get-scoped-credentials-allow-all-scope-cannot-add-an-action-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-scoped-credentials-allow-all-scope-cannot-add-an-action-denied"
GROUP = "scoped-credentials"
SERVICES = ["sts"]

_ALLOW_ALL = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role_policy(role_arn: str, *iam_actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": list(iam_actions), "Resource": role_arn},
            {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
        ],
    })


def _eventually(fn, *, retry: tuple[str, ...] = ("AccessDenied",), attempts: int = 10):
    """``fn()`` once IAM changes have propagated; refusals in ``retry`` are retried, bounded."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _as(ctx, creds: dict, service: str):
    return ctx.client(service, creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _denial(core: str, message: str) -> str:
    """The AccessDenied text ``core`` plus its per-request details suffix, whose console link
    must name the same authorization id the message ends with."""
    auth_id = message.rsplit(" ", 1)[-1]
    found = re.search(r"\. Go to (\S+) for complete details", message)
    link = found.group(1) if found else "<no details link>"
    assert link.endswith(f"/authorization-details/{auth_id}"), (
        f"the denial's details link does not name its authorization id: {message!r}"
    )
    return (
        f"{core}. Go to {link} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Credentials from GetScopedCredentials with an allow-all scope-down policy are still refused
    an action the role's own policy does not grant, and gain it only once the role grants it.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-gsc-widen-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=_role_policy(role_arn, "iam:GetRole"))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="grant"), "NoSuchEntity"))

    session_name = "scoped-widen"
    assumed = _eventually(lambda: ctx.client("sts").assume_role(
        RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=900))
    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session_name}"
    assert assumed["AssumedRoleUser"]["Arn"] == session_arn, (
        f"AssumeRole returned session ARN {assumed['AssumedRoleUser']['Arn']!r}"
    )
    base_sts = _as(ctx, assumed["Credentials"], "sts")

    scoped = _eventually(lambda: base_sts.get_scoped_credentials(Policy=_ALLOW_ALL))
    scoped_iam = _as(ctx, scoped["Credentials"], "iam")
    who = _as(ctx, scoped["Credentials"], "sts").get_caller_identity()
    assert who["Arn"] == session_arn, f"scoped credentials act as {who['Arn']!r}, not the session"

    # Positive control: an action both the role and the scope allow works.
    got = _eventually(lambda: scoped_iam.get_role(RoleName=role))["Role"]
    assert got["Arn"] == role_arn, f"GetRole through the scoped credentials read {got['Arn']!r}"

    # The scope allows every action, the role does not grant ListRoleTags: refused.
    code, message = _refusal(lambda: scoped_iam.list_role_tags(RoleName=role))
    expected = _denial(
        f"User: {session_arn} is not authorized to perform: iam:ListRoleTags on resource: "
        f"role {role} because no identity-based policy allows the iam:ListRoleTags action", message,
    )
    assert (code, message) == ("AccessDenied", expected), (
        f"ListRoleTags under an allow-all scope gave {code!r}: {message!r}"
    )

    # Once the role grants it, the same scoped credentials can call it.
    iam.put_role_policy(
        RoleName=role, PolicyName="grant",
        PolicyDocument=_role_policy(role_arn, "iam:GetRole", "iam:ListRoleTags"),
    )
    tags_seen = _eventually(lambda: scoped_iam.list_role_tags(RoleName=role))["Tags"]
    assert {"Key": "sim2real", "Value": CHECK} in tags_seen, (
        f"ListRoleTags after the role grant returned {tags_seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
