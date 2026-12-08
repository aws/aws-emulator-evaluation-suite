"""bot-policy-statements-build-and-dissolve-the-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-policy-statements-build-and-dissolve-the-policy"
GROUP = "resource-policy"
SERVICES = ["lexv2-models"]

_LEX_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_BOT_ID = re.compile(r"^[0-9a-zA-Z]{10}$")
_REVISION_ID = re.compile(r"^[0-9]{1,5}$")
_NO_POLICY_HEAD = "There is no policy for resourceArn "
_NO_POLICY_TAIL = ". Create a resource-based policy and try your request again."


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises as (code, message); an answer instead of a refusal fails."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got an answer: {reply!r}")


def _deleting(undo, absent: str):
    """Cleanup running ``undo``; only the ``absent`` code counts as already gone."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != absent:
                raise

    return _go


def _bot_role(ctx) -> str:
    """A permissionless role trusting Lex, deleted only after the bot."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lexstmt-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LEX_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_deleting(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _drop_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot and poll DescribeBot until it answers not-found."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 10))
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError("DescribeBot still found the bot after DeleteBot")
        time.sleep(2)


def _ready_bot(ctx, lex, role_arn: str) -> str:
    """A new bot, polled to Available; CreateBot is retried while the role propagates."""
    bot_name = ctx.unique_name("sim2real-lexstmt-")
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=bot_name,
                roleArn=role_arn,
                dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=120,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lex, b))
    until = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 60))
    while True:
        status = lex.describe_bot(botId=bot_id)["botStatus"]
        if status == "Available":
            return bot_id
        assert status == "Creating", f"bot status became {status!r} instead of 'Available'"
        assert time.monotonic() < until, "the bot stayed in 'Creating'"
        time.sleep(2)


def _statements(lex, arn: str) -> tuple[dict, str]:
    """The stored policy's statements keyed by Sid, and its revision."""
    stored = lex.describe_resource_policy(resourceArn=arn)
    body = {s["Sid"]: s for s in json.loads(stored["policy"])["Statement"]}
    return body, stored["revisionId"]


def _expect_no_policy(got: tuple[str, str], bot_id: str, when: str) -> None:
    """The not-found answer for a bot without a policy: its code, and its message naming the bot."""
    code, message = got
    assert code == "ResourceNotFoundException", f"{when}: the policy read answered code {code!r}"
    assert message.startswith(_NO_POLICY_HEAD) and message.endswith(_NO_POLICY_TAIL), (
        f"{when}: the not-found message reads {message!r}"
    )
    assert bot_id in message, f"{when}: the not-found message does not name the bot"


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A statement added to a bot with no policy creates one, further statements join it under a new
    revision, and removing the last statement deletes the policy itself.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_CreateResourcePolicyStatement.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DeleteResourcePolicyStatement.html
    """
    lex = ctx.client("lexv2-models")
    bot_id = _ready_bot(ctx, lex, _bot_role(ctx))
    assert _BOT_ID.match(bot_id), f"CreateBot returned botId {bot_id!r}, not 10 alphanumerics"
    arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    root = f"arn:aws:iam::{ctx.account}:root"
    caller = [{"arn": root}]

    def _written(sid: str, action: str) -> dict:
        return {"Sid": sid, "Effect": "Allow", "Principal": {"AWS": root}, "Action": action,
                "Resource": arn}

    got = _code_and_message(lambda: lex.describe_resource_policy(resourceArn=arn))
    _expect_no_policy(got, bot_id, "a fresh bot")

    first = lex.create_resource_policy_statement(
        resourceArn=arn, statementId="ReadBotSettings", effect="Allow",
        principal=caller, action=["lex:DescribeBot"],
    )
    ctx.on_cleanup(_deleting(
        lambda a=arn: lex.delete_resource_policy(resourceArn=a), "ResourceNotFoundException"
    ))
    assert first["resourceArn"] == arn, (
        f"the first statement was attached to {first.get('resourceArn')!r}, not the bot"
    )
    assert _REVISION_ID.match(first["revisionId"]), (
        f"the first statement returned revisionId {first['revisionId']!r}, not a decimal"
    )
    body, rev1 = _statements(lex, arn)
    want = {"ReadBotSettings": _written("ReadBotSettings", "lex:DescribeBot")}
    assert body == want, f"the created policy holds {body!r}, expected {want!r}"
    assert rev1 == first["revisionId"], (
        f"stored revision {rev1!r} differs from the one returned, {first['revisionId']!r}"
    )

    second = lex.create_resource_policy_statement(
        resourceArn=arn, statementId="ListBotLocales", effect="Allow",
        principal=caller, action=["lex:ListBotLocales"], expectedRevisionId=rev1,
    )
    rev2 = second["revisionId"]
    assert _REVISION_ID.match(rev2), f"the second statement returned revisionId {rev2!r}"
    assert rev2 != rev1, f"adding a statement left the revision at {rev1!r}"
    body, stored_rev = _statements(lex, arn)
    want["ListBotLocales"] = _written("ListBotLocales", "lex:ListBotLocales")
    assert body == want, f"after the second statement the policy holds {body!r}, expected {want!r}"
    assert stored_rev == rev2, f"stored revision {stored_rev!r}, the add returned {rev2!r}"

    lex.delete_resource_policy_statement(
        resourceArn=arn, statementId="ReadBotSettings", expectedRevisionId=rev2
    )
    body, rev3 = _statements(lex, arn)
    del want["ReadBotSettings"]
    assert body == want, f"after one removal the policy holds {body!r}, expected {want!r}"
    assert _REVISION_ID.match(rev3), f"the stored revisionId {rev3!r} is not a decimal"
    assert rev3 not in (rev1, rev2), f"removing a statement left the revision at {rev3!r}"

    lex.delete_resource_policy_statement(
        resourceArn=arn, statementId="ListBotLocales", expectedRevisionId=rev3
    )
    got = _code_and_message(lambda: lex.describe_resource_policy(resourceArn=arn))
    _expect_no_policy(got, bot_id, "after its last statement was removed")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
