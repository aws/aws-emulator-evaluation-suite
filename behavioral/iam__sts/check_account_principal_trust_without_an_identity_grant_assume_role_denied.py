"""account-principal-trust-without-an-identity-grant-assume-role-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-principal-trust-without-an-identity-grant-assume-role-denied"
GROUP = "trust"
SERVICES = ["iam", "sts"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_POLICY_NAME = "may-assume-the-account-trusting-role"
_TAIL_JOIN = " for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: "


def _deleting(undo, missing: str):
    """Teardown running ``undo``; the call answering ``missing`` (not found) is the only pass."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return _go


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; if it goes through, the check fails."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal; the call answered with keys {sorted(got)!r}")


def _while_propagating(fn, code: str, tries: int = 9):
    """``fn()`` repeated with a doubling pause while it raises ``code`` for a grant still in flight."""
    wait = 1.0
    for n in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or n == tries - 1:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 10.0)
    raise AssertionError("unreachable: retries ended with no answer")


def _expected_denial(message: str, principal: str, role_arn: str) -> str:
    """AssumeRole's implicit-deny text; the console link and authorization id are per request."""
    lead = (
        f"User: {principal} is not authorized to perform: sts:AssumeRole on resource: {role_arn}. Go to "
    )
    varying = message[len(lead):] if message.startswith(lead) else ""
    link, _, auth = varying.partition(_TAIL_JOIN)
    return f"{lead}{link or '<no link>'}{_TAIL_JOIN}{auth or '<no id>'}"


def _user_with_key(ctx, iam, prefix: str, grant_on: str | None = None):
    """One user of the check's own with a single access key, and an STS client signing as it;
    with ``grant_on`` the user holds its AssumeRole grant before the key is first used."""
    name = ctx.unique_name(prefix)
    user = iam.create_user(UserName=name, Tags=_TAG)["User"]
    ctx.on_cleanup(_deleting(lambda n=name: iam.delete_user(UserName=n), "NoSuchEntity"))
    if grant_on is not None:
        _grant(ctx, iam, name, grant_on)
    key = iam.create_access_key(UserName=name)["AccessKey"]
    ctx.on_cleanup(_deleting(
        lambda n=name, k=key["AccessKeyId"]: iam.delete_access_key(UserName=n, AccessKeyId=k),
        "NoSuchEntity",
    ))
    assert re.fullmatch(rf"arn:[\w-]+:iam::{ctx.account}:user/{re.escape(name)}", user["Arn"]), (
        f"CreateUser returned an ARN of unexpected form: {user['Arn']!r}"
    )
    signer = ctx.client("sts", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })
    who = _while_propagating(lambda: signer.get_caller_identity(), "InvalidClientTokenId")
    assert who["Arn"] == user["Arn"], f"the new key signs as {who['Arn']!r}, not as its user"
    return user, signer


def _grant(ctx, iam, user_name: str, role_arn: str) -> None:
    """Give ``user_name`` an inline policy allowing sts:AssumeRole on ``role_arn`` only."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": role_arn}],
    }
    iam.put_user_policy(UserName=user_name, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_deleting(
        lambda u=user_name: iam.delete_user_policy(UserName=u, PolicyName=_POLICY_NAME), "NoSuchEntity",
    ))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trust policy naming the account as principal admits only users whose own identity policy
    allows sts:AssumeRole: a policy-less user is refused AccessDenied while a granted twin assumes.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-xsvc-trusts-account-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]
    ctx.on_cleanup(_deleting(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role["Arn"] == f"arn:{partition}:iam::{ctx.account}:role/{role_name}", (
        f"CreateRole returned an ARN of unexpected form: {role['Arn']!r}"
    )
    holder, holder_sts = _user_with_key(ctx, iam, "sim2real-xsvc-granted-", grant_on=role["Arn"])
    bare, bare_sts = _user_with_key(ctx, iam, "sim2real-xsvc-bare-")

    def session_of(signer, session: str) -> str:
        # fixed-wait: IAM shows no condition for a new grant reaching STS, and STS can keep refusing
        # a key it refused early for minutes, so the first AssumeRole is held back briefly.
        time.sleep(10)
        out = _while_propagating(lambda: signer.assume_role(
            RoleArn=role["Arn"], RoleSessionName=session, DurationSeconds=900,
        ), "AccessDenied")
        return out["AssumedRoleUser"]["Arn"]

    # Control: the same trust admits a user whose identity policy allows the call.
    want_holder = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/granted-session"
    got_holder = session_of(holder_sts, "granted-session")
    assert got_holder == want_holder, f"the granted user's session is {got_holder!r}, expected {want_holder!r}"

    # The bare user is trusted through the account principal but holds no identity grant.
    code, message = _refused(lambda: bare_sts.assume_role(
        RoleArn=role["Arn"], RoleSessionName="bare-session", DurationSeconds=900,
    ))
    assert (code, message) == ("AccessDenied", _expected_denial(message, bare["Arn"], role["Arn"])), (
        f"a policy-less user's AssumeRole answered {code!r}: {message!r}"
    )
    assert iam.list_user_policies(UserName=bare["UserName"])["PolicyNames"] == [], (
        "the refused user gained an inline policy"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
