"""delete-bot-alias-drops-it-from-reads-and-frees-its-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bot-alias-drops-it-from-reads-and-frees-its-name"
GROUP = "aliases"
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
_STEP_WAIT_S = 240
_ALIAS_NOTE = "alias that is deleted and then named again"


def _budget(ctx, cap: float) -> float:
    """A wait bounded by what the runner still allows, never under a 30 s floor."""
    left = ctx.time_left()
    return max(30.0, min(cap, (left if left is not None else cap) - 60.0))


def _poll(read, done, wait_s: float, what: str):
    """Read until ``done`` holds; raise naming the last observation when time runs out."""
    deadline = time.monotonic() + wait_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {wait_s:.0f}s waiting for {what}; last saw {seen!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lexalias-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_LEX),
        Description="sim2real role assumed by a test bot",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    return arn


def _remove_bot(ctx, lex, bot_id: str) -> None:
    """DeleteBot at once, then wait until DescribeBot no longer finds it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def _status():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _poll(_status, lambda s: s is None, _budget(ctx, 120), "the bot to be deleted")


def _alias_names(lex, bot_id: str) -> dict[str, str]:
    """Every alias of the bot, id -> name, across all pages."""
    out: dict[str, str] = {}
    kwargs = {"botId": bot_id, "maxResults": 50}
    while True:
        page = lex.list_bot_aliases(**kwargs)
        for s in page["botAliasSummaries"]:
            out[s["botAliasId"]] = s["botAliasName"]
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


def _alias_status(lex, bot_id: str, alias_id: str):
    try:
        return lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_alias(lex, bot_id: str, alias_id: str):
    """Delete the alias unless a read shows it already gone or going."""

    def run_drop() -> None:
        if _alias_status(lex, bot_id, alias_id) in (None, "Deleting"):
            return
        lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id)

    return run_drop


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A live alias's name is refused to a second create; DeleteBotAlias echoes the ids, the alias
    leaves DescribeBotAlias and ListBotAliases while TestBotAlias stays, and its name is reusable.
    """
    lex = ctx.client("lexv2-models")
    role_arn = _make_role(ctx)
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-aliasbot-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _remove_bot(ctx, lex, bot_id))
    bot_status = _poll(
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        _budget(ctx, _STEP_WAIT_S),
        "the bot to leave Creating",
    )
    assert bot_status == "Available", f"the bot settled at {bot_status!r}, expected 'Available'"

    alias_name = "staging"
    made = lex.create_bot_alias(
        botId=bot_id,
        botAliasName=alias_name,
        description=_ALIAS_NOTE,
        tags={"sim2real": CHECK},
    )
    alias_id = made["botAliasId"]
    ctx.on_cleanup(_drop_alias(lex, bot_id, alias_id))
    settled = _poll(
        lambda: _alias_status(lex, bot_id, alias_id),
        lambda s: s not in (None, "Creating"),
        _budget(ctx, _STEP_WAIT_S),
        "the alias to become readable and leave Creating",
    )
    assert settled == "Available", f"the alias settled at {settled!r}, expected 'Available'"

    listed = _poll(
        lambda: _alias_names(lex, bot_id),
        lambda names: alias_id in names,
        _budget(ctx, 60),
        "ListBotAliases to show the new alias",
    )
    assert listed[alias_id] == alias_name, (
        f"ListBotAliases names the alias {listed[alias_id]!r}, expected {alias_name!r}"
    )
    assert listed.get("TSTALIASID") == "TestBotAlias", (
        f"ListBotAliases lacks the built-in TestBotAlias; it returned {sorted(listed.values())!r}"
    )

    code, message = _refusal(
        lambda: lex.create_bot_alias(botId=bot_id, botAliasName=alias_name, tags={"sim2real": CHECK})
    )
    assert (code, message) == (
        "PreconditionFailedException",
        f"Bot Alias with name {alias_name} already exists. Use another name.",
    ), f"creating a second alias named {alias_name!r} gave {code!r}: {message!r}"
    unchanged = _alias_names(lex, bot_id)
    assert sorted(unchanged.values()) == sorted(["TestBotAlias", alias_name]), (
        f"after the refused create ListBotAliases names {sorted(unchanged.values())!r}"
    )

    gone = lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id)
    assert gone["botAliasId"] == alias_id, (
        f"DeleteBotAlias echoed alias id of length {len(gone.get('botAliasId', ''))}, not the one deleted"
    )
    assert gone["botId"] == bot_id, "DeleteBotAlias echoed a bot id other than the alias's bot"
    assert gone["botAliasStatus"] in ("Available", "Deleting"), (
        f"DeleteBotAlias returned botAliasStatus {gone['botAliasStatus']!r}"
    )

    _poll(
        lambda: _alias_status(lex, bot_id, alias_id),
        lambda s: s is None,
        _budget(ctx, _STEP_WAIT_S),
        "DescribeBotAlias to stop finding the deleted alias",
    )
    code, message = _refusal(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id))
    assert (code, message) == (
        "ResourceNotFoundException",
        "Failed to retrieve resource since it does not exist",
    ), f"describing the deleted alias gave {code!r}: {message!r}"

    code, message = _refusal(lambda: lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id))
    assert (code, message) == (
        "PreconditionFailedException",
        "Failed to retrieve resource since it does not exist",
    ), f"deleting the alias a second time gave {code!r}: {message!r}"

    after = _poll(
        lambda: _alias_names(lex, bot_id),
        lambda names: alias_id not in names,
        _budget(ctx, 60),
        "ListBotAliases to drop the deleted alias",
    )
    assert after.get("TSTALIASID") == "TestBotAlias", (
        f"deleting one alias also removed TestBotAlias; ListBotAliases returned {after!r}"
    )

    again = lex.create_bot_alias(
        botId=bot_id, botAliasName=alias_name, tags={"sim2real": CHECK}
    )
    second_id = again["botAliasId"]
    ctx.on_cleanup(_drop_alias(lex, bot_id, second_id))
    assert again["botAliasName"] == alias_name, (
        f"recreating the alias returned name {again['botAliasName']!r}, expected {alias_name!r}"
    )
    assert second_id != alias_id, "the recreated alias reused the deleted alias's id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
