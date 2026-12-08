"""policy-statement-delete-denies-only-the-removed-grant."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-statement-delete-denies-only-the-removed-grant"
GROUP = "resource-policy"
SERVICES = ["lexv2-models"]

_LABEL = ("sim2real", CHECK)
_SESSION_ARN = re.compile(r"arn:aws[a-z-]*:sts::\d{12}:assumed-role/[\w+=,.@-]+/grant-holder")
_BOT_ARN = re.compile(r"arn:aws[a-z-]*:lex:[a-z0-9-]+:\d{12}:bot/[0-9A-Z]{10}")


def _seconds_for_a_wait(ctx) -> float:
    """A wait's bound: the runner's remaining time less room for teardown, at least 30 s."""
    left = ctx.time_left()
    return max(30.0, (300.0 if left is None else left) - 90.0)


def _until(ctx, probe, label: str):
    """Return ``probe()`` once it is truthy; the first read is immediate, later ones 2 s apart."""
    stop = time.monotonic() + _seconds_for_a_wait(ctx)
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {label}; last saw {value!r}")
        time.sleep(2)


def _refused(call):
    """The (code, message) pair a refused ``call`` returns, with the session and bot ARNs in the
    message replaced by placeholders once each matches its ARN shape; an accepted call fails."""
    try:
        answer = call()
    except ClientError as err:
        message = err.response["Error"].get("Message", "")
        message = _BOT_ARN.sub("<bot-arn>", _SESSION_ARN.sub("<session-arn>", message))
        return err.response["Error"]["Code"], message
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quietly_absent(undo, *missing_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing_codes:
                raise

    return run_undo


def _role(iam, name: str, trusted: dict) -> str:
    trust = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": trusted, "Action": "sts:AssumeRole"}]})
    made = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                           Tags=[{"Key": _LABEL[0], "Value": _LABEL[1]}])
    return made["Role"]["Arn"]


def _retire_bot(ctx, lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)

    def missing() -> bool:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(ctx, missing, "the deleted bot to disappear")


def _new_bot(lex, name: str, service_role_arn: str) -> str:
    """The new bot's id; ValidationException is retried while IAM propagates the service role."""
    for attempt in range(8):
        try:
            created = lex.create_bot(
                botName=name, roleArn=service_role_arn, dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300, botTags={_LABEL[0]: _LABEL[1]})
            return created["botId"]
        except ClientError as err:
            if err.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _session(sts, role_arn: str) -> dict:
    """Keys for a session of ``role_arn``; AccessDenied is retried while its trust propagates."""
    for attempt in range(8):
        try:
            keys = sts.assume_role(RoleArn=role_arn, RoleSessionName="grant-holder")["Credentials"]
            return {"aws_access_key_id": keys["AccessKeyId"],
                    "aws_secret_access_key": keys["SecretAccessKey"],
                    "aws_session_token": keys["SessionToken"]}
        except ClientError as err:
            if err.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _permitted(call) -> bool:
    try:
        call()
    except ClientError as err:
        if err.response["Error"]["Code"] == "AccessDeniedException":
            return False
        raise
    return True


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting one statement from a bot's resource policy denies a role only the action that
    statement granted; deleting the last one deletes the policy, and a new grant restores access.
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    svc_name = ctx.unique_name("sim2real-behav-lexsvc-")
    svc_arn = _role(iam, svc_name, {"Service": "lexv2.amazonaws.com"})
    ctx.on_cleanup(_quietly_absent(lambda: iam.delete_role(RoleName=svc_name), "NoSuchEntity"))
    holder_name = ctx.unique_name("sim2real-behav-lexholder-")
    holder_arn = _role(iam, holder_name, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    ctx.on_cleanup(_quietly_absent(lambda: iam.delete_role(RoleName=holder_name), "NoSuchEntity"))

    bot_id = _new_bot(lex, ctx.unique_name("sim2real-behav-lexstmt-"), svc_arn)
    ctx.on_cleanup(_quietly_absent(lambda: _retire_bot(ctx, lex, bot_id),
                                   "ResourceNotFoundException"))
    _until(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"] == "Available",
           "the bot to reach Available")
    bot_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"

    keys = _session(ctx.client("sts"), holder_arn)
    holder = ctx.client("lexv2-models", creds=keys)

    def describe():
        return holder.describe_bot(botId=bot_id)

    def locales():
        return holder.list_bot_locales(botId=bot_id, botVersion="DRAFT")

    def not_authorized(action: str) -> tuple:
        return ("AccessDeniedException",
                f"User: <session-arn> is not authorized to perform: lex:{action} on resource: "
                f"<bot-arn> because no identity-based policy allows the lex:{action} action")

    def statement(sid: str, action: str) -> dict:
        return {"Sid": sid, "Effect": "Allow", "Principal": {"AWS": holder_arn},
                "Action": action, "Resource": bot_arn}

    def past_authentication():
        answer = _refused(describe)
        return None if answer[0] == "UnrecognizedClientException" else answer

    # A freshly issued session of a new role may not be recognized yet; with no policy, it is denied.
    got = _until(ctx, past_authentication, "the role's session to be recognized")
    assert got == not_authorized("DescribeBot"), f"before any policy, the role got {got!r}"

    created = lex.create_resource_policy(resourceArn=bot_arn, policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [statement("ReadBot", "lex:DescribeBot"),
                      statement("ListLocales", "lex:ListBotLocales")]}))
    ctx.on_cleanup(_quietly_absent(lambda: lex.delete_resource_policy(resourceArn=bot_arn),
                                   "ResourceNotFoundException"))
    _until(ctx, lambda: _permitted(describe) and _permitted(locales),
           "both statements to let the role in")

    lex.delete_resource_policy_statement(
        resourceArn=bot_arn, statementId="ReadBot", expectedRevisionId=created["revisionId"])
    _until(ctx, lambda: not _permitted(describe), "DescribeBot to lose its statement")
    got = _refused(describe)
    assert got == not_authorized("DescribeBot"), f"the removed grant's call gave {got!r}"
    kept = locales()
    assert kept["botId"] == bot_id and kept.get("botLocaleSummaries") == [], (
        f"the remaining grant's ListBotLocales answered {kept!r}"
    )
    now = lex.describe_resource_policy(resourceArn=bot_arn)
    left = json.loads(now["policy"])["Statement"]
    assert [s["Sid"] for s in left] == ["ListLocales"], f"the policy kept statements {left!r}"
    assert now["revisionId"] == "2", f"removing one statement left revision {now['revisionId']!r}"

    lex.delete_resource_policy_statement(resourceArn=bot_arn, statementId="ListLocales")
    got = _refused(lambda: lex.describe_resource_policy(resourceArn=bot_arn))
    assert got == ("ResourceNotFoundException",
                   "There is no policy for resourceArn <bot-arn>. Create a resource-based "
                   "policy and try your request again."), (
        f"after its last statement went, DescribeResourcePolicy gave {got!r}"
    )
    _until(ctx, lambda: not _permitted(locales), "ListBotLocales to lose the last statement")
    got = _refused(locales)
    assert got == not_authorized("ListBotLocales"), f"with no policy left, the role got {got!r}"

    restored = lex.create_resource_policy(resourceArn=bot_arn, policy=json.dumps({
        "Version": "2012-10-17", "Statement": [statement("ReadBot", "lex:DescribeBot")]}))
    assert restored["revisionId"] == "1", (
        f"a policy created after the old one was deleted began at {restored['revisionId']!r}"
    )
    _until(ctx, lambda: _permitted(describe), "the restored statement to let DescribeBot in")
    assert describe()["botId"] == bot_id, "the restored grant's DescribeBot named another bot"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
