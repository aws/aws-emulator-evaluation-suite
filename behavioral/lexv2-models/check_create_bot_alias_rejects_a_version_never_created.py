"""create-bot-alias-rejects-a-version-never-created."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bot-alias-rejects-a-version-never-created"
GROUP = "versioning"
SERVICES = ["lexv2-models"]

_LOCALE = "en_US"
_LEX_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BOT_MOVING = ("Creating", "Updating", "Versioning", "Importing")
_LOCALE_MOVING = ("Creating", "Building", "ReadyExpressTesting", "Processing", "Importing")
_GONE = "ResourceNotFoundException"


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by what the runner leaves this check, keeping room for teardown."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(5.0, min(want_s, left - 60.0))


def _until(read, settled, what: str, budget_s: float):
    """Read until ``settled(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _version_status(lex, bot_id: str, version: str):
    """The version's status, or None while Lex does not know it (just after CreateBotVersion)."""
    try:
        return lex.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _drop_version(lex, bot_id: str, version: str) -> None:
    """DeleteBotVersion once the bot has finished versioning; a version already gone is done."""
    _until(lambda: _bot_status(lex, bot_id), lambda s: s not in _BOT_MOVING, "the bot", 240.0)
    try:
        lex.delete_bot_version(botId=bot_id, botVersion=version, skipResourceInUseCheck=True)
    except ClientError as exc:
        err = exc.response["Error"]
        # Lex answers a delete of a version it no longer holds with this code and message.
        if (err["Code"], err["Message"]) == (
                "PreconditionFailedException", "Failed to retrieve resource since it does not exist"):
            return
        raise


def _bot_status(lex, bot_id: str):
    """The bot's status, or None once Lex no longer knows it."""
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _drop_bot(lex, bot_id: str) -> None:
    """Wait out a version in progress (DeleteBot refuses then), delete, and wait until it is gone."""
    if _until(lambda: _bot_status(lex, bot_id), lambda s: s not in _BOT_MOVING, "the bot", 240.0):
        try:
            lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise
    _until(lambda: _bot_status(lex, bot_id), lambda s: s is None, "the bot delete", 120.0)


def _role(ctx) -> str:
    """A role only Lex may assume; Lex needs no permission to build and version a text bot."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lexrole-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LEX_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn




def _built_version(ctx, lex) -> tuple[str, str]:
    """A bot with one built en_US locale and a version cut from it, each torn down with the check."""
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexbot-"),
        roleArn=_role(ctx),
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    assert re.fullmatch(r"[0-9A-Z]{10}", bot_id), f"CreateBot returned botId {bot_id!r}"
    _until(lambda: lex.describe_bot(botId=bot_id), lambda b: b["botStatus"] not in _BOT_MOVING,
           "the new bot", _budget(ctx, 120.0))
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
           lambda d: d["botLocaleStatus"] not in _LOCALE_MOVING, "the new locale", _budget(ctx, 120.0))
    lex.create_intent(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName="BookTable",
                      sampleUtterances=[{"utterance": "book a table for dinner"}])
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
        lambda d: d["botLocaleStatus"] not in _LOCALE_MOVING, "the locale build", _budget(ctx, 400.0),
    )
    assert built["botLocaleStatus"] == "Built", (
        f"the draft locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}"
    )
    version = lex.create_bot_version(
        botId=bot_id, botVersionLocaleSpecification={_LOCALE: {"sourceBotVersion": "DRAFT"}},
    )["botVersion"]
    ctx.on_cleanup(lambda: _drop_version(lex, bot_id, version))
    assert re.fullmatch(r"[1-9][0-9]{0,4}", version), f"CreateBotVersion returned version {version!r}"
    _until(lambda: _version_status(lex, bot_id, version),
           lambda s: s is not None and s not in _BOT_MOVING, "the new version", _budget(ctx, 300.0))
    snap = lex.describe_bot_version(botId=bot_id, botVersion=version)
    assert snap["botStatus"] == "Available", (
        f"the version settled at {snap['botStatus']!r}: {snap.get('failureReasons')!r}"
    )
    return bot_id, version


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _aliases_named(lex, bot_id: str, name: str) -> list[dict]:
    """Every ListBotAliases summary of the bot under exactly ``name``, across all pages."""
    found, kwargs = [], {"botId": bot_id}
    while True:
        page = lex.list_bot_aliases(**kwargs)
        found.extend(s for s in page["botAliasSummaries"] if s["botAliasName"] == name)
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateBotAlias naming a version the bot never had is refused and lists no alias; the same
    alias on the version that exists reaches Available and serves that version.
    """
    lex = ctx.client("lexv2-models")
    bot_id, version = _built_version(ctx, lex)
    alias_name = ctx.unique_name("sim2real-lexalias-")
    missing = str(int(version) + 1)

    def _create(target: str) -> dict:
        made = lex.create_bot_alias(botId=bot_id, botAliasName=alias_name, botVersion=target,
                                    tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(
            lambda: lex.delete_bot_alias(botId=bot_id, botAliasId=made["botAliasId"],
                                         skipResourceInUseCheck=True), _GONE))
        return made

    got = _refusal(lambda: _create(missing))
    assert got == ("PreconditionFailedException",
                   "Failed to retrieve parent resource since it does not exist"), (
        f"CreateBotAlias on version {missing}, which does not exist, answered {got!r}"
    )
    assert _aliases_named(lex, bot_id, alias_name) == [], (
        "ListBotAliases lists the refused alias name"
    )

    made = _create(version)
    alias_id = made["botAliasId"]
    assert re.fullmatch(r"[0-9A-Z]{10}", alias_id), f"CreateBotAlias returned id {alias_id!r}"
    alias = _until(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id),
                   lambda a: a["botAliasStatus"] != "Creating", "the new alias", _budget(ctx, 120.0))
    assert alias["botAliasStatus"] == "Available", (
        f"the alias on version {version} settled at {alias['botAliasStatus']!r}"
    )
    assert (alias["botAliasName"], alias["botVersion"], alias["botId"]) == (
        alias_name, version, bot_id), (
        f"DescribeBotAlias serves name/version {(alias['botAliasName'], alias['botVersion'])!r}"
    )
    listed = _aliases_named(lex, bot_id, alias_name)
    assert [(s["botAliasId"], s["botVersion"], s["botAliasStatus"]) for s in listed] == [
        (alias_id, version, "Available")], (
        f"ListBotAliases serves {[(s['botVersion'], s['botAliasStatus']) for s in listed]!r} under "
        f"the alias name, expected one Available alias on version {version}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
