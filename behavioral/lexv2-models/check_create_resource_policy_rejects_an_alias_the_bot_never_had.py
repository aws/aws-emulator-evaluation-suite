"""create-resource-policy-rejects-an-alias-the-bot-never-had."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-resource-policy-rejects-an-alias-the-bot-never-had'
GROUP = 'resource-policy'
SERVICES = ['lexv2-models']

_BOT_ID = re.compile(r"[0-9A-Z]{10}")
_DRAFT_ALIAS = "TSTALIASID"
# Ten characters in the alias id grammar; a bot created moments ago has no alias by this id.
_NEVER_MADE = "NOALIAS000"


def _quietly_gone(call, *missing: str):
    """A teardown running ``call()``; only the resource's own not-found codes are swallowed."""

    def teardown() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return teardown


def _wait_for(read, ok, what: str, limit_s: float):
    """Re-read until ``ok(value)``; past ``limit_s`` fail naming the last value."""
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} never settled in {limit_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal_of(call):
    """``(code, message)`` of a refused ``call``; an accepted one fails the check with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {answer!r}")


def _delete_bot_and_wait(lex, bot_id: str) -> None:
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
            raise AssertionError("DescribeBot still found the bot 45s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resource policy for a bot alias ARN whose alias the bot never had is refused as not found and
    leaves nothing to read, while the same document on the bot's draft alias is stored.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_CreateResourcePolicy.html
    """
    lex, iam = ctx.client("lexv2-models"), ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-lexnoal-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN that is not this account's role of the name sent"
    )
    partition = role_arn.split(":")[1]

    bot_id = lex.create_bot(botName=ctx.unique_name("sim2real-behav-lexnoal-"), roleArn=role_arn,
                            dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                            botTags={"sim2real": CHECK})["botId"]
    ctx.on_cleanup(_quietly_gone(lambda: _delete_bot_and_wait(lex, bot_id), "ResourceNotFoundException"))
    assert _BOT_ID.fullmatch(bot_id), f"CreateBot returned a bot id of {len(bot_id)} characters"
    _wait_for(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
              "the new bot", 120)
    _wait_for(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=_DRAFT_ALIAS)["botAliasStatus"],
              lambda s: s == "Available", "the draft alias", 120)

    prefix = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}"
    real_arn, ghost_arn = f"{prefix}/{_DRAFT_ALIAS}", f"{prefix}/{_NEVER_MADE}"
    root = f"arn:{partition}:iam::{ctx.account}:root"

    def document(resource: str) -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Sid": "OwnAccountText", "Effect": "Allow", "Principal": {"AWS": root},
            "Action": "lex:RecognizeText", "Resource": resource}]})

    code, message = _refusal_of(lambda: lex.create_resource_policy(
        resourceArn=ghost_arn, policy=document(ghost_arn)))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"A resource policy can't be retrieved because resource {ghost_arn} doesn't exist. "
        "Create the resource before creating a policy for it."), (
        f"a policy for an alias never created answered {code!r}: {message!r}"
    )

    code, message = _refusal_of(lambda: lex.describe_resource_policy(resourceArn=ghost_arn))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"A resource policy can't be retrieved because resource {ghost_arn} doesn't exist. "
        "Create the resource before creating a policy for it."), (
        f"after the refusal the never-created alias's policy read answered {code!r}: {message!r}"
    )

    stored = lex.create_resource_policy(resourceArn=real_arn, policy=document(real_arn))
    ctx.on_cleanup(_quietly_gone(lambda: lex.delete_resource_policy(resourceArn=real_arn),
                                 "ResourceNotFoundException"))
    assert stored["revisionId"] == "1", f"the draft alias's policy got revision {stored['revisionId']!r}"
    held = lex.describe_resource_policy(resourceArn=real_arn)
    assert json.loads(held["policy"]) == json.loads(document(real_arn)), (
        f"the draft alias's policy reads back as {held['policy']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
