"""untagging-added-keys-restores-the-bot-tag-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untagging-added-keys-restores-the-bot-tag-set"
GROUP = "tagging"
SERVICES = ["lexv2-models"]

_ID = re.compile(r"^[0-9A-Z]{10}$")
_ROLE_ARN = re.compile(r"^arn:(aws[a-z-]*):iam::\d{12}:role/sim2real-")
_LEX_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _wait_for(read, wanted, what: str, limit_s: float = 180.0):
    """Read until ``wanted(value)``; tag writes may surface late, so each compare is polled."""
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if wanted(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"timed out after {limit_s}s on {what}; last read {value!r}")
        time.sleep(2)


def _remove_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _bot_present(lex, bot_id: str) -> bool:
    try:
        lex.describe_bot(botId=bot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _remove_bot(lex, bot_id: str) -> None:
    """Delete the bot and its aliases, and wait for it to be gone before the role goes."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _bot_present(lex, bot_id), lambda p: not p, "the bot's deletion", 240.0)


def _remove_alias(lex, bot_id: str, alias_id: str) -> None:
    """DeleteBotAlias; an alias that is already gone is refused with PreconditionFailedException."""
    try:
        lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PreconditionFailedException":
            raise
        try:
            lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
        except ClientError as gone:
            if gone.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        raise


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """TagResource adds keys to a bot's tag set and UntagResource of exactly those keys gives back
    the set CreateBot applied, without touching the tags of the bot's own alias.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/tagging.html
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    role_name = ctx.unique_name("sim2real-lextags-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_LEX_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role_name))
    shape = _ROLE_ARN.match(role_arn)
    assert shape, f"CreateRole returned an ARN shaped {role_arn!r}"
    partition = shape.group(1)

    created_with = {"sim2real": CHECK, "costcenter": "lex-1234"}
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lextags-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags=created_with,
    )["botId"]
    ctx.on_cleanup(lambda: _remove_bot(lex, bot_id))
    assert _ID.match(bot_id), f"CreateBot returned a bot id shaped {bot_id!r}"
    state = _wait_for(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                      lambda s: s != "Creating", "the bot leaving Creating")
    assert state == "Available", f"the bot settled at {state!r}, expected 'Available'"

    alias_tags = {"sim2real": CHECK, "channel": "voice"}
    alias_id = lex.create_bot_alias(botId=bot_id, botAliasName="TaggedAlias", tags=alias_tags)[
        "botAliasId"
    ]
    ctx.on_cleanup(lambda: _remove_alias(lex, bot_id, alias_id))
    assert _ID.match(alias_id), f"CreateBotAlias returned an alias id shaped {alias_id!r}"

    bot_arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    alias_arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}"

    def bot_tags() -> dict:
        return lex.list_tags_for_resource(resourceARN=bot_arn)["tags"]

    def alias_tag_map() -> dict:
        return lex.list_tags_for_resource(resourceARN=alias_arn)["tags"]

    before = _wait_for(bot_tags, lambda t: t == created_with, "ListTagsForResource on the new bot")
    _wait_for(alias_tag_map, lambda t: t == alias_tags, "ListTagsForResource on the new alias")

    added = {"stage": "beta", "owner": "conversations"}
    lex.tag_resource(resourceARN=bot_arn, tags=added)
    grown = _wait_for(bot_tags, lambda t: t == {**before, **added},
                      "the added keys appearing beside the creation tags")
    assert set(grown) == set(created_with) | set(added), f"the bot lists keys {sorted(grown)!r}"
    assert alias_tag_map() == alias_tags, "tagging the bot changed the tags its alias lists"

    lex.untag_resource(resourceARN=bot_arn, tagKeys=sorted(added))
    restored = _wait_for(bot_tags, lambda t: not set(added) & set(t),
                         "the untagged keys leaving the bot's tag set")
    assert restored == before, (
        f"after untagging the added keys the bot lists {restored!r}, expected {before!r}"
    )

    lex.untag_resource(resourceARN=bot_arn, tagKeys=["never-set"])
    for _ in range(3):
        unchanged = bot_tags()
        assert unchanged == before, (
            f"untagging a key the bot never carried changed its tags to {unchanged!r}"
        )
    assert alias_tag_map() == alias_tags, "untagging the bot changed the tags its alias lists"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
