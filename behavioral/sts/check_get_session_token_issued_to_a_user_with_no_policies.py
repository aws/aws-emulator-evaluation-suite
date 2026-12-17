"""get-session-token-issued-to-a-user-with-no-policies."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-token-issued-to-a-user-with-no-policies"
GROUP = "session-token"
SERVICES = ["sts"]

# A just-created access key is refused until it propagates; these codes mean "not yet".
_KEY_NOT_READY = ("InvalidClientTokenId", "SignatureDoesNotMatch")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(fn):
    """``fn()`` once a new key is accepted: an answer or a refusal that is not propagation."""
    delay = 1.0
    for attempt in range(10):
        try:
            return ("ok", fn())
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _KEY_NOT_READY or attempt == 9:
                return (code, exc.response["Error"].get("Message", ""))
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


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


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An IAM user with no policies at all still gets credentials from GetSessionToken, and
    they act as that same user, while a call that does need a permission is refused for it.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getsessiontoken.html
    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-gst-nopol-")
    created = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    assert re.fullmatch(r"AIDA[A-Z0-9]{16,}", created["UserId"]), (
        f"UserId is not a user unique id (AIDA and 16+ upper-case alphanumerics): "
        f"{len(created['UserId'])} chars"
    )
    user_arn = f"arn:aws:iam::{ctx.account}:user/{user}"

    key = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["AccessKeyId"]: iam.delete_access_key(UserName=user, AccessKeyId=kid),
        "NoSuchEntity"))

    attached = iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]
    inline = iam.list_user_policies(UserName=user)["PolicyNames"]
    groups = iam.list_groups_for_user(UserName=user)["Groups"]
    assert (attached, inline, groups) == ([], [], []), (
        f"the new user carries policies or groups: {attached!r} {inline!r} {groups!r}"
    )

    user_sts = ctx.client("sts", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })

    # GetFederationToken needs sts:GetFederationToken, which nothing grants this user.
    code, message = _settled(lambda: user_sts.get_federation_token(Name="no-grant"))
    expected = _denial(
        f"User: {user_arn} is not authorized to perform: sts:GetFederationToken on resource: "
        f"arn:aws:sts::{ctx.account}:federated-user/no-grant", message,
    )
    assert (code, message) == ("AccessDenied", expected), (
        f"GetFederationToken for the policy-less user gave {code!r}: {message!r}"
    )

    outcome, issued = _settled(lambda: user_sts.get_session_token(DurationSeconds=900))
    assert outcome == "ok", f"GetSessionToken for the policy-less user was refused: {issued!r}"
    creds = issued["Credentials"]
    assert creds["AccessKeyId"] != key["AccessKeyId"] and creds["SessionToken"], (
        "GetSessionToken returned the long-term key or no session token"
    )

    session_sts = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    outcome, who = _settled(session_sts.get_caller_identity)
    assert outcome == "ok", f"the session credentials were not accepted: {who!r}"
    assert (who["Arn"], who["UserId"], who["Account"]) == (user_arn, created["UserId"], ctx.account), (
        f"the session acts as {who['Arn']!r} (user id matches: {who['UserId'] == created['UserId']})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
