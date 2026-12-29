"""get-session-token-still-issued-under-an-explicit-deny-of-its-action."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-token-still-issued-under-an-explicit-deny-of-its-action"
GROUP = "session-token"
SERVICES = ["sts"]

_POLICY = "token-actions"
# A fresh access key or session is refused with these codes until IAM has propagated it.
_NOT_YET_VALID = ("InvalidClientTokenId", "SignatureDoesNotMatch")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(call):
    """``("ok", answer)`` or ``(code, message)`` for one call."""
    try:
        return ("ok", call())
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))


def _await(ctx, call, done, what: str, budget_s: float = 240.0):
    """Repeat ``call`` with backoff until ``done(outcome)``.

    A policy change can take minutes to reach STS for a key it has already seen.
    """
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    last = None
    for _ in range(10):
        last = _outcome(call)
        if done(last) or time.monotonic() + pause > deadline:
            break
        time.sleep(pause)  # poll-interval: IAM propagation backoff
        pause = min(pause * 2, 30.0)
    if not done(last):
        raise AssertionError(f"{what} never happened; last outcome {last!r}")
    return last


def _with_details(sentence: str, message: str) -> str:
    """``sentence`` followed by the authorization-details pointer AWS appends to a denial.

    The pointer's id is minted per request, so it is read from ``message`` and must agree
    with the console link that carries it.
    """
    auth_id = message.rsplit(" ", 1)[-1]
    _, _, rest = message.partition(". Go to ")
    link = rest.split(" ", 1)[0]
    assert link.endswith(f"#/authorization-details/{auth_id}"), (
        f"the denial's console link does not carry its authorization id: {message!r}"
    )
    return (
        f"{sentence}. Go to {link} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
    )


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny of sts:GetSessionToken does not stop an IAM user's GetSessionToken, while a
    Deny in the same document refuses GetFederationToken: policies do not control the former.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getsessiontoken.html
    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-gstdeny-")
    made = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    user_id, user_arn = made["UserId"], made["Arn"]
    assert re.fullmatch(r"AIDA[A-Z0-9]{16,}", user_id), (
        f"the user's unique id is not of the AIDA form: {len(user_id)} characters"
    )
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:user/{re.escape(user)}", user_arn), (
        f"the user's ARN does not name this account and user: {user_arn!r}"
    )
    partition = user_arn.split(":", 2)[1]

    blocked = f"arn:{partition}:sts::{ctx.account}:federated-user/blocked"
    # One document, so the allow seen working proves both Deny statements are in force too.
    document = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:GetFederationToken", "Resource": "*"},
        {"Effect": "Deny", "Action": "sts:GetSessionToken", "Resource": "*"},
        {"Effect": "Deny", "Action": "sts:GetFederationToken", "Resource": blocked},
    ]}
    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName=_POLICY), "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"))
    assert re.fullmatch(r"AKIA[A-Z0-9]{16,}", key_id), (
        f"the new access key id is not of the AKIA form: {len(key_id)} characters"
    )
    key_sts = ctx.client("sts", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"],
    })

    fed = _await(ctx, lambda: key_sts.get_federation_token(Name="open", DurationSeconds=900),
                 lambda o: o[0] == "ok", "GetFederationToken for an unblocked name being allowed")
    fed_arn = fed[1]["FederatedUser"]["Arn"]
    assert fed_arn == f"arn:{partition}:sts::{ctx.account}:federated-user/open", (
        f"GetFederationToken returned federated user {fed_arn!r}"
    )

    # A replica still without the document refuses with no explicit deny; wait for one that has it.
    code, message = _await(
        ctx, lambda: key_sts.get_federation_token(Name="blocked", DurationSeconds=900),
        lambda o: o[0] != "ok" and "with an explicit deny" in o[1],
        "GetFederationToken for the name its Deny covers being refused")
    sentence = (
        f"User: {user_arn} is not authorized to perform: sts:GetFederationToken on resource: "
        f"{blocked} with an explicit deny"
    )
    assert (code, message) == ("AccessDenied", _with_details(sentence, message)), (
        f"GetFederationToken under the explicit Deny gave {code!r}: {message!r}"
    )

    issued = _outcome(lambda: key_sts.get_session_token(DurationSeconds=900))
    assert issued[0] == "ok", (
        f"GetSessionToken was refused under a Deny that names its action: {issued!r}"
    )
    temp = issued[1]["Credentials"]
    assert re.fullmatch(r"ASIA[A-Z0-9]{16}", temp["AccessKeyId"]) and temp["SessionToken"], (
        f"GetSessionToken returned no temporary key: {len(temp['AccessKeyId'])}-character id"
    )
    session_sts = ctx.client("sts", creds={
        "aws_access_key_id": temp["AccessKeyId"],
        "aws_secret_access_key": temp["SecretAccessKey"],
        "aws_session_token": temp["SessionToken"],
    })
    who = _await(ctx, session_sts.get_caller_identity,
                 lambda o: o[0] not in _NOT_YET_VALID, "the session being accepted")
    assert who[0] == "ok", f"the issued session was not accepted: {who!r}"
    assert (who[1]["Arn"], who[1]["UserId"]) == (user_arn, user_id), (
        f"the issued session acts as {who[1]['Arn']!r}; its user id is the user's: "
        f"{who[1]['UserId'] == user_id}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
