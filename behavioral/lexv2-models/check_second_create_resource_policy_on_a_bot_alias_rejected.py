"""second-create-resource-policy-on-a-bot-alias-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'second-create-resource-policy-on-a-bot-alias-rejected'
GROUP = 'resource-policy'
SERVICES = ['lexv2-models']

_BOT_ID = re.compile(r"[0-9A-Z]{10}")
_ALIAS = "TSTALIASID"


def _tolerating(call, *missing: str):
    """Run ``call()`` at teardown, accepting only ``missing`` codes as already deleted."""

    def teardown() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return teardown


def _settled(read, ok, what: str, limit_s: float):
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} had not settled after {limit_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refused_with(call):
    """``(code, message)`` of the refusal; success fails the check and shows what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request succeeded: {answer!r}")


def _bot_gone(lex, bot_id: str) -> None:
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
            raise AssertionError("the deleted bot was still described after 45s")
        time.sleep(2)


def _grant(principal: str, action: str, resource: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "AliasCaller", "Effect": "Allow", "Principal": {"AWS": principal},
        "Action": action, "Resource": resource}]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateResourcePolicy on a bot alias that already has a policy is refused and leaves the stored
    document and revision as they were; UpdateResourcePolicy replaces it under the next revision.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_CreateResourcePolicy.html
    """
    lex, iam = ctx.client("lexv2-models"), ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-lexdup-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerating(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN that is not this account's role of the name sent"
    )
    partition = role_arn.split(":")[1]

    bot_id = lex.create_bot(botName=ctx.unique_name("sim2real-behav-lexdup-"), roleArn=role_arn,
                            dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                            botTags={"sim2real": CHECK})["botId"]
    ctx.on_cleanup(_tolerating(lambda: _bot_gone(lex, bot_id), "ResourceNotFoundException"))
    assert _BOT_ID.fullmatch(bot_id), f"CreateBot returned a bot id of {len(bot_id)} characters"
    _settled(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available", "the bot", 120)
    _settled(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=_ALIAS)["botAliasStatus"],
             lambda s: s == "Available", "the draft alias", 120)

    alias_arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{_ALIAS}"
    root = f"arn:{partition}:iam::{ctx.account}:root"
    original = _grant(root, "lex:RecognizeText", alias_arn)
    replacement = _grant(root, "lex:StartConversation", alias_arn)

    lex.create_resource_policy(resourceArn=alias_arn, policy=json.dumps(original))
    ctx.on_cleanup(_tolerating(lambda: lex.delete_resource_policy(resourceArn=alias_arn),
                               "ResourceNotFoundException"))

    code, message = _refused_with(lambda: lex.create_resource_policy(
        resourceArn=alias_arn, policy=json.dumps(replacement)))
    assert (code, message) == (
        "PreconditionFailedException",
        f"Couldn't create policy because one exists for resourceArn {alias_arn}. To create a new "
        "policy for the resource, either update the existing policy or remove the existing policy "
        "before creating a new one."), (
        f"a second CreateResourcePolicy on the alias answered {code!r}: {message!r}"
    )

    kept = lex.describe_resource_policy(resourceArn=alias_arn)
    assert (kept["revisionId"], json.loads(kept["policy"])) == ("1", original), (
        f"after the refused create the alias policy reads revision {kept['revisionId']!r}: {kept['policy']!r}"
    )

    updated = lex.update_resource_policy(resourceArn=alias_arn, policy=json.dumps(replacement))
    assert updated["revisionId"] == "2", f"UpdateResourcePolicy answered revision {updated['revisionId']!r}"
    now = lex.describe_resource_policy(resourceArn=alias_arn)
    assert (now["revisionId"], json.loads(now["policy"])) == ("2", replacement), (
        f"after the update the alias policy reads revision {now['revisionId']!r}: {now['policy']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
