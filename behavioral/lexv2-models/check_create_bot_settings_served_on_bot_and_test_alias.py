"""create-bot-settings-served-on-bot-and-test-alias."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-bot-settings-served-on-bot-and-test-alias'
GROUP = 'bot-settings'
SERVICES = ['lexv2-models']

_BOT_ID = re.compile(r"[0-9a-zA-Z]{10}")
_ROLE_ARN = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:role/.+")
_DESCRIPTION = "Answers questions about opening hours of a library branch."
_TTL = 420


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _bot_state(lex, bot_id: str) -> str:
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "gone"
        raise


def _remove_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot and wait until it no longer describes, so its role outlives it."""
    if _bot_state(lex, bot_id) == "gone":
        return
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    _wait(lambda: _bot_state(lex, bot_id), lambda s: s == "gone", "bot deletion", budget_s)


def _create_bot(lex, **request):
    """CreateBot, retried while IAM has not yet made the new role visible to Lex."""
    for attempt in range(8):
        try:
            return lex.create_bot(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The description, role, data privacy, idle-session TTL, botType Bot and disabled error logging
    CreateBot is given are what DescribeBot serves once the bot is Available, with no bot members,
    and the bot and its built-in test alias each carry the tag set the create assigned to them.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_CreateBot.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(60.0, min(240.0, left / 3))

    role = ctx.unique_name("sim2real-behav-lexset-role-")
    bot_name = ctx.unique_name("sim2real-behav-lexset-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    assert _ROLE_ARN.fullmatch(role_arn), f"CreateRole returned an ARN of unexpected shape ({len(role_arn)} chars)"
    partition = role_arn.split(":")[1]

    bot_tags = {"sim2real": CHECK, "team": "branch-services"}
    alias_tags = {"sim2real": CHECK, "stage": "draft-testing"}
    settings = {
        "botName": bot_name,
        "description": _DESCRIPTION,
        "roleArn": role_arn,
        "dataPrivacy": {"childDirected": True},
        "idleSessionTTLInSeconds": _TTL,
        "botType": "Bot",
        "errorLogSettings": {"enabled": False},
    }
    created = _create_bot(lex, botTags=bot_tags, testBotAliasTags=alias_tags, **settings)
    bot_id = created["botId"]
    assert _BOT_ID.fullmatch(bot_id), f"CreateBot returned a bot id of unexpected shape: {len(bot_id)} chars"
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lex, b, budget))

    described = _wait(lambda: lex.describe_bot(botId=bot_id),
                      lambda r: r["botStatus"] == "Available", "the new bot", budget)
    assert described["botStatus"] == "Available", (
        f"bot ended {described['botStatus']!r} with reasons {described.get('failureReasons')!r}"
    )
    served = {key: described.get(key) for key in settings}
    assert served == settings, f"DescribeBot served {served!r}, expected the created {settings!r}"
    assert described["botId"] == bot_id, "DescribeBot served a different bot id than CreateBot returned"
    assert "botMembers" not in described, (
        f"a bot created without members serves botMembers {described.get('botMembers')!r}"
    )

    bot_arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    on_bot = lex.list_tags_for_resource(resourceARN=bot_arn)["tags"]
    assert on_bot == bot_tags, f"the bot carries tags {on_bot!r}, expected {bot_tags!r}"

    aliases, token = [], None
    while True:
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases.extend(page["botAliasSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    alias_ids = sorted(a["botAliasId"] for a in aliases)
    assert alias_ids == ["TSTALIASID"], f"a new bot lists aliases {alias_ids!r}, expected only the test alias"

    alias_arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/TSTALIASID"
    on_alias = lex.list_tags_for_resource(resourceARN=alias_arn)["tags"]
    assert on_alias == alias_tags, f"the test alias carries tags {on_alias!r}, expected {alias_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
