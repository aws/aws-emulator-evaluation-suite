"""trust-policy-naming-a-user-admits-that-user-without-an-identity-grant."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-policy-naming-a-user-admits-that-user-without-an-identity-grant"
GROUP = "trust"
SERVICES = ["iam", "sts"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_DETAILS = " for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: "


def _gone_ok(undo, code: str):
    """A teardown calling ``undo``; only ``code`` (the resource's not-found) counts as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return _run


def _denied(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that goes through fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused; it answered with keys {sorted(answer)!r}")


def _settling(fn, waiting_on: str, budget: int = 9):
    """``fn()``, retried with growing pauses while it raises ``waiting_on`` (IAM propagation)."""
    pause = 1.0
    for attempt in range(budget):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != waiting_on or attempt == budget - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable: the retry loop ended without an answer")


def _denial_text(message: str, caller_arn: str, role_arn: str) -> str:
    """The AssumeRole denial for ``caller_arn``; only the console link and authorization id vary."""
    head = f"User: {caller_arn} is not authorized to perform: sts:AssumeRole on resource: {role_arn}. Go to "
    rest = message[len(head):] if message.startswith(head) else ""
    link, _, auth_id = rest.partition(_DETAILS)
    return f"{head}{link or '<no link>'}{_DETAILS}{auth_id or '<no id>'}"


def _new_user(ctx, iam, prefix: str):
    """A user of the check's own, with one access key and no policy at all."""
    name = ctx.unique_name(prefix)
    user = iam.create_user(UserName=name, Tags=_TAG)["User"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_user(UserName=n), "NoSuchEntity"))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    ctx.on_cleanup(_gone_ok(
        lambda n=name, k=key["AccessKeyId"]: iam.delete_access_key(UserName=n, AccessKeyId=k),
        "NoSuchEntity",
    ))
    sts = ctx.client("sts", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })
    return user, sts


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role whose trust policy names one IAM user ARN lets that user assume it with only its
    own access key, no identity policy needed; another policy-less user of the account is refused.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
    """
    iam = ctx.client("iam")
    named, named_sts = _new_user(ctx, iam, "sim2real-xsvc-named-")
    other, other_sts = _new_user(ctx, iam, "sim2real-xsvc-other-")
    for user in (named, other):
        assert re.fullmatch(rf"arn:[\w-]+:iam::{ctx.account}:user/{re.escape(user['UserName'])}", user["Arn"]), (
            f"CreateUser returned an ARN of unexpected form: {user['Arn']!r}"
        )

    role_name = ctx.unique_name("sim2real-xsvc-trusts-user-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": named["Arn"]},
            "Action": "sts:AssumeRole",
        }],
    }
    role = _settling(lambda: iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG,
    ), "MalformedPolicyDocument")["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    attached = iam.list_attached_user_policies(UserName=named["UserName"])["AttachedPolicies"]
    inline = iam.list_user_policies(UserName=named["UserName"])["PolicyNames"]
    assert attached == [] and inline == [], f"the named user holds policies: {attached!r} {inline!r}"

    # A new access key and a new trust grant each take a moment to reach STS.
    named_who = _settling(lambda: named_sts.get_caller_identity(), "InvalidClientTokenId")
    assert named_who["Arn"] == named["Arn"], f"the named user's key signs as {named_who['Arn']!r}"
    session_name = "named-user-session"
    # fixed-wait: IAM shows no condition for a new grant reaching STS, and STS can keep refusing
    # a key it refused early for minutes, so the first AssumeRole is held back briefly.
    time.sleep(10)
    assumed = _settling(lambda: named_sts.assume_role(
        RoleArn=role["Arn"], RoleSessionName=session_name, DurationSeconds=900,
    ), "AccessDenied")
    partition = named["Arn"].split(":")[1]
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{session_name}"
    assert assumed["AssumedRoleUser"]["Arn"] == session_arn, (
        f"AssumeRole named session {assumed['AssumedRoleUser']['Arn']!r}, expected {session_arn!r}"
    )
    creds = assumed["Credentials"]
    as_role = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    who = _settling(lambda: as_role.get_caller_identity(), "InvalidClientTokenId")
    assert who["Arn"] == session_arn, f"the issued credentials sign as {who['Arn']!r}, expected {session_arn!r}"
    assert who["UserId"] == assumed["AssumedRoleUser"]["AssumedRoleId"], (
        "GetCallerIdentity UserId differs from the AssumedRoleId AssumeRole returned"
    )
    assert who["UserId"].startswith(role["RoleId"] + ":"), "the session's UserId is not keyed by the role's id"

    # The user the trust policy does not name holds a working key, and is refused.
    other_who = _settling(lambda: other_sts.get_caller_identity(), "InvalidClientTokenId")
    assert other_who["Arn"] == other["Arn"], f"the second key signs as {other_who['Arn']!r}"
    code, message = _denied(lambda: other_sts.assume_role(
        RoleArn=role["Arn"], RoleSessionName="unnamed-user-session", DurationSeconds=900,
    ))
    assert (code, message) == ("AccessDenied", _denial_text(message, other["Arn"], role["Arn"])), (
        f"an unnamed user's AssumeRole answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
