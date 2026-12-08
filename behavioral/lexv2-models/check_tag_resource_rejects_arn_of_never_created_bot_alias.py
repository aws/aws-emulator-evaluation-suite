"""tag-resource-rejects-arn-of-never-created-bot-alias."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-rejects-arn-of-never-created-bot-alias"
GROUP = "tagging"
SERVICES = ["lexv2-models"]

_TEN = re.compile(r"^[0-9A-Z]{10}$")
_ROLE = re.compile(r"^arn:(aws[a-z-]*):iam::\d{12}:role/sim2real-")
_TRUSTS_LEX = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_NOT_TAGGABLE = ("ResourceNotFoundException",
                 "Cannot perform tagging operation on resource since it does not exist")


def _code_and_message(call) -> tuple[str, str]:
    """The (code, message) ``call`` fails with; an accepted call fails the check instead."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the call should have been refused but returned {got!r}")


def _until(read, ok, what: str, limit_s: float = 180.0):
    deadline = time.monotonic() + limit_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"no {what} within {limit_s}s; last read {got!r}")
        time.sleep(2)


def _role_gone(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _bot_gone(lex, bot_id: str) -> None:
    """DeleteBot, polled until DescribeBot reports not-found so the role is removed after it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def missing() -> bool:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(missing, bool, "bot deletion", 240.0)


def _alias_gone(lex, bot_id: str, alias_id: str) -> None:
    """DeleteBotAlias; for an alias already deleted it answers PreconditionFailedException."""
    try:
        lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PreconditionFailedException":
            raise


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """TagResource and ListTagsForResource refuse a bot-alias ARN naming an alias that was never
    created with 404 ResourceNotFoundException, while the same tags apply to the bot's real alias.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/tagging.html
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    role_name = ctx.unique_name("sim2real-lextagrej-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUSTS_LEX,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _role_gone(iam, role_name))
    parsed = _ROLE.match(role_arn)
    assert parsed, f"CreateRole returned an ARN shaped {role_arn!r}"

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lextagrej-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=120,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _bot_gone(lex, bot_id))
    assert _TEN.match(bot_id), f"CreateBot returned a bot id shaped {bot_id!r}"
    ready = _until(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                   lambda s: s != "Creating", "bot leaving Creating")
    assert ready == "Available", f"the bot settled at {ready!r}, expected 'Available'"

    alias_id = lex.create_bot_alias(
        botId=bot_id, botAliasName="RealAlias", tags={"sim2real": CHECK},
    )["botAliasId"]
    ctx.on_cleanup(lambda: _alias_gone(lex, bot_id, alias_id))
    assert _TEN.match(alias_id), f"CreateBotAlias returned an alias id shaped {alias_id!r}"

    prefix = f"arn:{parsed.group(1)}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/"
    real_arn = prefix + alias_id
    phantom_id = "Q" * 10 if alias_id != "Q" * 10 else "R" * 10
    phantom_arn = prefix + phantom_id

    _until(lambda: lex.list_tags_for_resource(resourceARN=real_arn)["tags"],
           lambda t: t == {"sim2real": CHECK}, "creation tags on the real alias")

    refused = _code_and_message(
        lambda: lex.tag_resource(resourceARN=phantom_arn, tags={"release": "r1"})
    )
    assert refused == _NOT_TAGGABLE, f"TagResource on the never-created alias answered {refused!r}"

    unread = _code_and_message(lambda: lex.list_tags_for_resource(resourceARN=phantom_arn))
    assert unread == _NOT_TAGGABLE, (
        f"ListTagsForResource on the never-created alias answered {unread!r}"
    )
    alias_ids: set[str] = set()
    page = lex.list_bot_aliases(botId=bot_id)
    while True:
        alias_ids.update(a["botAliasId"] for a in page["botAliasSummaries"])
        if not page.get("nextToken"):
            break
        page = lex.list_bot_aliases(botId=bot_id, nextToken=page["nextToken"])
    assert alias_id in alias_ids, f"ListBotAliases omits the real alias: {sorted(alias_ids)!r}"
    assert phantom_id not in alias_ids, (
        "the refused TagResource left an alias with the never-created id in ListBotAliases"
    )
    untouched = lex.list_tags_for_resource(resourceARN=real_arn)["tags"]
    assert untouched == {"sim2real": CHECK}, (
        f"the refused TagResource changed the real alias's tags to {untouched!r}"
    )

    lex.tag_resource(resourceARN=real_arn, tags={"release": "r1"})
    applied = _until(lambda: lex.list_tags_for_resource(resourceARN=real_arn)["tags"],
                     lambda t: "release" in t, "the tag on the real alias")
    assert applied == {"sim2real": CHECK, "release": "r1"}, (
        f"the identical TagResource on the real alias left tags {applied!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
