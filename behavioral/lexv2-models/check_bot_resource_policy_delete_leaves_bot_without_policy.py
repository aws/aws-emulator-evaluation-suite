"""bot-resource-policy-delete-leaves-bot-without-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-resource-policy-delete-leaves-bot-without-policy"
GROUP = "resource-policy"
SERVICES = ["lexv2-models"]

_ASSUME_BY_LEX = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_REVISION = re.compile(r"^[0-9]+$")
_BOT = re.compile(r"^[0-9a-zA-Z]{10}$")
_MISSING_OPENS = "There is no policy for resourceArn "
_MISSING_CLOSES = ". Create a resource-based policy and try your request again."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _assert_missing(got: tuple[str, str], bot_id: str, step: str) -> None:
    """A policy-not-found refusal: its exact code and a stated-form message naming the bot."""
    code, message = got
    assert code == "ResourceNotFoundException", f"{step} answered code {code!r}"
    assert message.startswith(_MISSING_OPENS) and message.endswith(_MISSING_CLOSES), (
        f"{step} answered the message {message!r}"
    )
    assert bot_id in message, f"{step} answered a message that does not name the bot"


def _gone_or_raise(undo, missing_code: str):
    """A teardown that treats only ``missing_code`` as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing_code:
                raise

    return _run


def _own_role(ctx) -> str:
    """A role Lex may assume, with no permissions; removed after the bot is gone."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-lexpol-del-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_LEX),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _gone_or_raise(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity")
    )
    return arn


def _remove_bot(ctx, lex, bot_id: str) -> None:
    """DeleteBot, then wait until DescribeBot answers not-found so the role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 10))
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the bot was still present after DeleteBot")
        time.sleep(2)


def _available_bot(ctx, lex, role_arn: str) -> str:
    """CreateBot (retrying while the new role propagates) and poll until Available."""
    name = ctx.unique_name("sim2real-lexpol-del-")
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=name,
                roleArn=role_arn,
                dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lex, b))
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 60))
    while True:
        status = lex.describe_bot(botId=bot_id)["botStatus"]
        if status == "Available":
            return bot_id
        assert status == "Creating", f"the new bot settled at {status!r}, expected 'Available'"
        assert time.monotonic() < deadline, "the new bot never left 'Creating'"
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A bot's resource policy reads back as written, DeleteResourcePolicy removes it so reads and a
    second delete answer not-found, and the bot then accepts a fresh policy.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DeleteResourcePolicy.html
    """
    lex = ctx.client("lexv2-models")
    bot_id = _available_bot(ctx, lex, _own_role(ctx))
    assert _BOT.match(bot_id), f"CreateBot returned botId {bot_id!r}, not 10 alphanumerics"
    bot_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    owner = f"arn:aws:iam::{ctx.account}:root"
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "OwnerMayDescribe",
                "Effect": "Allow",
                "Principal": {"AWS": owner},
                "Action": "lex:DescribeBot",
                "Resource": bot_arn,
            },
            {
                "Sid": "OwnerMayListLocales",
                "Effect": "Allow",
                "Principal": {"AWS": owner},
                "Action": "lex:ListBotLocales",
                "Resource": bot_arn,
            },
        ],
    }

    created = lex.create_resource_policy(resourceArn=bot_arn, policy=json.dumps(document))
    ctx.on_cleanup(_gone_or_raise(
        lambda a=bot_arn: lex.delete_resource_policy(resourceArn=a), "ResourceNotFoundException"
    ))
    assert created["resourceArn"] == bot_arn, (
        f"CreateResourcePolicy named resource {created.get('resourceArn')!r}, not the bot's ARN"
    )
    revision = created["revisionId"]
    assert _REVISION.match(revision), f"revisionId {revision!r} is not a decimal number"

    stored = lex.describe_resource_policy(resourceArn=bot_arn)
    assert stored["revisionId"] == revision, (
        f"DescribeResourcePolicy revision {stored['revisionId']!r}, created as {revision!r}"
    )
    assert json.loads(stored["policy"]) == document, (
        f"the stored policy differs from what was written: {stored['policy']!r}"
    )

    lex.delete_resource_policy(resourceArn=bot_arn, expectedRevisionId=revision)

    got = _refusal(lambda: lex.describe_resource_policy(resourceArn=bot_arn))
    _assert_missing(got, bot_id, "reading the deleted policy")
    got = _refusal(lambda: lex.delete_resource_policy(resourceArn=bot_arn))
    _assert_missing(got, bot_id, "deleting the policy again")

    again = lex.create_resource_policy(resourceArn=bot_arn, policy=json.dumps(document))
    assert _REVISION.match(again["revisionId"]), (
        f"a policy written after the delete got revisionId {again['revisionId']!r}"
    )
    reread = lex.describe_resource_policy(resourceArn=bot_arn)
    assert json.loads(reread["policy"]) == document, (
        f"the policy written after the delete reads back as {reread['policy']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
