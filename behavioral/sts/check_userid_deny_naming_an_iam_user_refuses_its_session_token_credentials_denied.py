"""userid-deny-naming-an-iam-user-refuses-its-session-token-credentials-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "userid-deny-naming-an-iam-user-refuses-its-session-token-credentials-denied"
GROUP = "session-permissions"
SERVICES = ["sts"]

_POLICY = "userid-gate"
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


def _await(ctx, call, done, what: str, budget_s: float = 180.0):
    """Repeat ``call`` with backoff until ``done(outcome)``; a new user's policy reaches STS late."""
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny on aws:userid equal to an IAM user's unique id refuses the user's GetSessionToken
    credentials as it refuses the user's own key; a role-session-form value does not match them.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-userid
    """
    iam = ctx.client("iam")
    label = [{"Key": "sim2real", "Value": CHECK}]
    user = ctx.unique_name("sim2real-uidgate-u-")
    made = iam.create_user(UserName=user, Tags=label)["User"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    user_id, user_arn = made["UserId"], made["Arn"]
    assert re.fullmatch(r"AIDA[A-Z0-9]{16,}", user_id), (
        f"the user's unique id is not of the AIDA form: {len(user_id)} characters"
    )
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:user/{re.escape(user)}", user_arn), (
        f"the user's ARN does not name this account and user: {user_arn!r}"
    )

    partition = user_arn.split(":", 2)[1]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]})

    roles = {}
    for part in ("open", "gated"):
        name = ctx.unique_name(f"sim2real-uidgate-{part}-")
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust, Tags=label)["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
        assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
            f"the {part} role's ARN does not name this account and role: {arn!r}"
        )
        roles[part] = (name, arn)

    # One document, so the allow seen working proves both Deny statements are in force too.
    # The open role's Deny uses the role-session form "<id>:*", which a user never matches.
    gate = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Resource": [roles["open"][1], roles["gated"][1]]},
        {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": roles["open"][1],
         "Condition": {"StringLike": {"aws:userid": f"{user_id}:*"}}},
        {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": roles["gated"][1],
         "Condition": {"StringEquals": {"aws:userid": user_id}}},
    ]}
    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=json.dumps(gate))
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

    minted = _await(ctx, lambda: key_sts.get_session_token(DurationSeconds=900),
                    lambda o: o[0] not in _NOT_YET_VALID, "the new key being accepted")
    assert minted[0] == "ok", f"GetSessionToken for the user was refused: {minted!r}"
    temp = minted[1]["Credentials"]
    assert re.fullmatch(r"ASIA[A-Z0-9]{16,}", temp["AccessKeyId"]), (
        f"GetSessionToken returned a key id not of the ASIA form: "
        f"{len(temp['AccessKeyId'])} characters"
    )
    assert isinstance(temp["SessionToken"], str) and temp["SessionToken"], (
        "GetSessionToken returned an empty session token"
    )
    session_sts = ctx.client("sts", creds={
        "aws_access_key_id": temp["AccessKeyId"],
        "aws_secret_access_key": temp["SecretAccessKey"],
        "aws_session_token": temp["SessionToken"],
    })
    who = _await(ctx, session_sts.get_caller_identity,
                 lambda o: o[0] not in _NOT_YET_VALID, "the session being accepted")
    assert who[0] == "ok", f"the session's GetCallerIdentity was refused: {who!r}"
    assert (who[1]["Arn"], who[1]["UserId"]) == (user_arn, user_id), (
        f"the session acts as {who[1]['Arn']!r}; its user id is the user's: "
        f"{who[1]['UserId'] == user_id}"
    )

    def assume(client, part, session_name):
        return lambda: client.assume_role(RoleArn=roles[part][1], RoleSessionName=session_name,
                                          DurationSeconds=900)

    open_name = roles["open"][0]
    gated_arn = roles["gated"][1]
    # STS words an AssumeRole denial without naming which policy refused it.
    sentence = f"User: {user_arn} is not authorized to perform: sts:AssumeRole on resource: {gated_arn}"
    for which, client in (("key", key_sts), ("session", session_sts)):
        got = _await(ctx, assume(client, "open", f"open-{which}"), lambda o: o[0] == "ok",
                     f"AssumeRole of the open role through the {which} being allowed")
        assumed = got[1]["AssumedRoleUser"]["Arn"]
        assert assumed.endswith(f":assumed-role/{open_name}/open-{which}"), (
            f"AssumeRole of the open role through the {which} returned session {assumed!r}"
        )

        code, message = _outcome(assume(client, "gated", f"gated-{which}"))
        assert code != "ok", (
            f"AssumeRole of the role whose Deny names the user's id was allowed through the {which}"
        )
        assert (code, message) == ("AccessDenied", _with_details(sentence, message)), (
            f"AssumeRole of the role whose Deny names the user's id, through the {which}, gave "
            f"{code!r}: {message!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
