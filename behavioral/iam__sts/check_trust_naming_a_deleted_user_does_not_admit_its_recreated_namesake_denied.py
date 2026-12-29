"""trust-naming-a-deleted-user-does-not-admit-its-recreated-namesake-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-naming-a-deleted-user-does-not-admit-its-recreated-namesake-denied"
GROUP = "trust"
SERVICES = ["iam", "sts"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_AUTH_TAIL = " for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: "


def _undo(fn, absent: str):
    """Teardown calling ``fn``; the resource's own not-found ``absent`` is the only tolerated code."""

    def _call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != absent:
                raise

    return _call


def _error_of(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused; it answered with keys {sorted(reply)!r}")


def _backoff(fn, transient: str, attempts: int = 9):
    """``fn()`` with doubling pauses while it raises ``transient``, a change still reaching STS."""
    pause = 1.0
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != transient or n == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable: no attempt returned")


def _not_authorized(message: str, caller: str, role_arn: str) -> str:
    """AssumeRole's refusal text for ``caller``; the console link and authorization id are minted per call."""
    start = f"User: {caller} is not authorized to perform: sts:AssumeRole on resource: {role_arn}. Go to "
    minted = message[len(start):] if message.startswith(start) else ""
    link, _, auth = minted.partition(_AUTH_TAIL)
    return f"{start}{link or '<no link>'}{_AUTH_TAIL}{auth or '<no id>'}"


def _make_user(ctx, iam, name: str):
    """User ``name`` with one access key, and an STS client that signs as it once the key is live."""
    user = iam.create_user(UserName=name, Tags=_TAG)["User"]
    ctx.on_cleanup(_undo(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    assert re.fullmatch(r"AIDA[A-Z0-9]{16,}", user["UserId"]), f"unexpected UserId shape {user['UserId']!r}"
    key_id, sts = _signer(ctx, iam, user)
    return user, key_id, sts


def _signer(ctx, iam, user):
    """A new access key for ``user`` and an STS client signing with it, once the key is live."""
    name = user["UserName"]
    key = iam.create_access_key(UserName=name)["AccessKey"]
    ctx.on_cleanup(_undo(
        lambda k=key["AccessKeyId"]: iam.delete_access_key(UserName=name, AccessKeyId=k), "NoSuchEntity",
    ))
    sts = ctx.client("sts", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })
    who = _backoff(lambda: sts.get_caller_identity(), "InvalidClientTokenId")
    assert who["Arn"] == user["Arn"], f"the new key signs as {who['Arn']!r}, not as its user"
    return key["AccessKeyId"], sts


def _trusted_principal(iam, role_name: str):
    """The single AWS principal the role's trust policy names, as IAM stores it now."""
    doc = iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]
    doc = json.loads(doc) if isinstance(doc, str) else doc
    return doc["Statement"][0]["Principal"]["AWS"]


def _principal_becomes(iam, role_name: str, want: str, reads: int = 15):
    """The trusted principal, read every 2 s until it equals ``want`` or ``reads`` run out."""
    shown = _trusted_principal(iam, role_name)
    for _ in range(reads):
        if shown == want:
            break
        time.sleep(2)
        shown = _trusted_principal(iam, role_name)
    return shown


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trust policy binds a named user by its unique id: once that user is deleted the trust shows
    the old id, and a new user given the same name is refused until the trust names it again.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
    """
    iam = ctx.client("iam")
    user_name = ctx.unique_name("sim2real-xsvc-namesake-")
    first, first_key, first_sts = _make_user(ctx, iam, user_name)

    role_name = ctx.unique_name("sim2real-xsvc-trusts-namesake-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": first["Arn"]}, "Action": "sts:AssumeRole"}],
    }
    role = _backoff(lambda: iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG,
    ), "MalformedPolicyDocument")["Role"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    def assumes(sts, session: str) -> str:
        # fixed-wait: IAM shows no condition for a new grant reaching STS, and STS can keep refusing
        # a key it refused early for minutes, so the first AssumeRole is held back briefly.
        time.sleep(10)
        out = _backoff(lambda: sts.assume_role(
            RoleArn=role["Arn"], RoleSessionName=session, DurationSeconds=900,
        ), "AccessDenied")
        return out["AssumedRoleUser"]["Arn"]

    partition = role["Arn"].split(":")[1]
    session_prefix = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/"
    got = assumes(first_sts, "first-user")
    assert got == session_prefix + "first-user", f"the trusted user's session is {got!r}"

    iam.delete_access_key(UserName=user_name, AccessKeyId=first_key)
    iam.delete_user(UserName=user_name)
    gone = None
    for _ in range(15):  # the delete may take a moment to show in reads
        try:
            iam.get_user(UserName=user_name)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        time.sleep(2)
    assert gone == ("NoSuchEntity", f"The user with name {user_name} cannot be found."), (
        f"GetUser of the deleted user answered {gone!r}"
    )

    # IAM rewrites the stored principal to the deleted user's unique id; the rewrite may lag.
    shown = _principal_becomes(iam, role_name, first["UserId"])
    assert shown == first["UserId"], f"the trust names {shown!r}, expected the deleted user's unique id"

    second, _, second_sts = _make_user(ctx, iam, user_name)
    assert second["Arn"] == first["Arn"], "the recreated user should carry the same ARN"
    assert second["UserId"] != first["UserId"], "the recreated user reused the deleted user's unique id"
    code, message = _error_of(lambda: second_sts.assume_role(
        RoleArn=role["Arn"], RoleSessionName="second-user", DurationSeconds=900,
    ))
    assert (code, message) == ("AccessDenied", _not_authorized(message, second["Arn"], role["Arn"])), (
        f"the namesake's AssumeRole answered {code!r}: {message!r}"
    )

    # Naming the ARN again binds the trust to the new user. STS may keep refusing the key it has
    # just refused for minutes, so the new user signs the identical call with a fresh key.
    # IAM refuses a principal it cannot resolve yet, as it does for a just-created user.
    _backoff(lambda: iam.update_assume_role_policy(
        RoleName=role_name, PolicyDocument=json.dumps(trust),
    ), "MalformedPolicyDocument")
    rebound = _principal_becomes(iam, role_name, second["Arn"])
    assert rebound == second["Arn"], f"after the update the trust names {rebound!r}, expected the user ARN"
    _, fresh_sts = _signer(ctx, iam, second)
    got = assumes(fresh_sts, "second-user")
    assert got == session_prefix + "second-user", f"the re-trusted namesake's session is {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
