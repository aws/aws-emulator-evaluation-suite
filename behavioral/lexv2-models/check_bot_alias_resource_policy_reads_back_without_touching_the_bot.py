"""bot-alias-resource-policy-reads-back-without-touching-the-bot."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'bot-alias-resource-policy-reads-back-without-touching-the-bot'
GROUP = 'resource-policy'
SERVICES = ['lexv2-models']

_BOT_ID = re.compile(r"[0-9A-Z]{10}")
_DRAFT_ALIAS = "TSTALIASID"


def _gone_ok(call, *missing: str):
    """Cleanup wrapper: ``call()`` must succeed unless AWS answers one of ``missing``."""

    def wrapped() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return wrapped


def _poll(read, done, what: str, limit_s: float):
    """Read until ``done(value)``; raise with the last value once ``limit_s`` passes."""
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not settle within {limit_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refused(call):
    """``(code, message)`` AWS refused ``call`` with; an accepted call fails, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _remove_role(iam, name: str) -> None:
    iam.delete_role(RoleName=name)


def _remove_bot(lex, bot_id: str) -> None:
    """DeleteBot, then wait until DescribeBot no longer knows it."""
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    end = time.monotonic() + 45
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("the bot was still described 45s after DeleteBot")
        time.sleep(2)


def _policy(principal: str, action: str, resource: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "OwnAccountRuntime", "Effect": "Allow", "Principal": {"AWS": principal},
        "Action": action, "Resource": resource}]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A resource policy created on a bot alias ARN reads back as the document it was given, revision
    by revision, while the bot that owns the alias still has no policy of its own.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/security_iam_resource-based-policy-examples.html
    """
    lex, iam = ctx.client("lexv2-models"), ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-lexpol-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN that is not this account's role of the name sent"
    )
    partition = role_arn.split(":")[1]

    bot_id = lex.create_bot(botName=ctx.unique_name("sim2real-behav-lexpol-"), roleArn=role_arn,
                            dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                            botTags={"sim2real": CHECK})["botId"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_bot(lex, bot_id), "ResourceNotFoundException"))
    assert _BOT_ID.fullmatch(bot_id), f"CreateBot returned a bot id of {len(bot_id)} characters"
    _poll(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
          "the new bot", 120)
    _poll(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=_DRAFT_ALIAS)["botAliasStatus"],
          lambda s: s == "Available", "the bot's draft alias", 120)

    prefix = f"arn:{partition}:lex:{ctx.region}:{ctx.account}"
    alias_arn = f"{prefix}:bot-alias/{bot_id}/{_DRAFT_ALIAS}"
    bot_arn = f"{prefix}:bot/{bot_id}"
    root = f"arn:{partition}:iam::{ctx.account}:root"

    first = _policy(root, "lex:RecognizeText", alias_arn)
    made = lex.create_resource_policy(resourceArn=alias_arn, policy=json.dumps(first))
    ctx.on_cleanup(_gone_ok(lambda: lex.delete_resource_policy(resourceArn=alias_arn),
                            "ResourceNotFoundException"))
    assert (made["resourceArn"], made["revisionId"]) == (alias_arn, "1"), (
        f"CreateResourcePolicy answered revision {made.get('revisionId')!r} for a resource ARN "
        f"{'equal to' if made.get('resourceArn') == alias_arn else 'other than'} the alias ARN sent"
    )

    held = lex.describe_resource_policy(resourceArn=alias_arn)
    assert held["resourceArn"] == alias_arn, "DescribeResourcePolicy answered for another resource"
    assert held["revisionId"] == "1", f"the alias policy reads revision {held['revisionId']!r}"
    assert json.loads(held["policy"]) == first, f"the alias policy reads back as {held['policy']!r}"

    no_bot_policy = (
        "ResourceNotFoundException",
        f"There is no policy for resourceArn {bot_arn}. "
        "Create a resource-based policy and try your request again.")
    got = _refused(lambda: lex.describe_resource_policy(resourceArn=bot_arn))
    assert got == no_bot_policy, f"the owning bot's policy read answered {got!r}"

    second = _policy(root, "lex:RecognizeUtterance", alias_arn)
    moved = lex.update_resource_policy(resourceArn=alias_arn, policy=json.dumps(second),
                                       expectedRevisionId="1")
    assert moved["revisionId"] == "2", f"UpdateResourcePolicy answered revision {moved['revisionId']!r}"
    now = lex.describe_resource_policy(resourceArn=alias_arn)
    assert (now["revisionId"], json.loads(now["policy"])) == ("2", second), (
        f"after the update the alias policy reads revision {now['revisionId']!r}: {now['policy']!r}"
    )
    got = _refused(lambda: lex.describe_resource_policy(resourceArn=bot_arn))
    assert got == no_bot_policy, f"after the update the owning bot's policy read answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
