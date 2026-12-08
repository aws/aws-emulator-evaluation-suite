"""list-bot-locales-serves-created-locales-by-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-bot-locales-serves-created-locales-by-name"
GROUP = "locales"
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
_PHASE_WAIT_S = 240
# Each locale gets its own description so a summary served under the wrong locale shows.
_DESCRIPTIONS = {"en_US": "American English answers", "en_GB": "British English answers"}


def _bounded(ctx, cap: float) -> float:
    """The wait allowed now: at most ``cap``, under the runner's deadline, never below 30 s."""
    left = ctx.time_left()
    return max(30.0, min(cap, (left if left is not None else cap) - 60.0))


def _until(read, ok, wait_s: float, what: str):
    deadline = time.monotonic() + wait_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {wait_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _rejection(fn) -> tuple[str, str]:
    """The ``(code, message)`` a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused but answered {answer!r}")


def _locale_state(lex, bot_id: str, locale_id: str):
    try:
        return lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=locale_id)[
            "botLocaleStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lexloc-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LEX_TRUST),
        Description="sim2real bot role for a locale listing",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _delete() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_delete)
    return arn


def _bot_gone(ctx, lex, bot_id: str) -> None:
    """Delete the bot, then read until it is no longer found."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def _read():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "gone"
            raise

    _until(_read, lambda s: s == "gone", _bounded(ctx, 120), "the bot's deletion")


def _summaries(lex, bot_id: str, **extra) -> tuple[list[dict], set[tuple[str, str]]]:
    """All DRAFT locale summaries in served order, and the (botId, botVersion) each page echoed."""
    rows: list[dict] = []
    echoes: set[tuple[str, str]] = set()
    kwargs = {"botId": bot_id, "botVersion": "DRAFT", "maxResults": 1, **extra}
    while True:
        page = lex.list_bot_locales(**kwargs)
        echoes.add((page["botId"], page["botVersion"]))
        rows += page["botLocaleSummaries"]
        if not page.get("nextToken"):
            return rows, echoes
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBotLocales serves each DRAFT locale the bot was given, with its name, description and
    NotBuilt status, sorts both ways and filters by locale name, and drops a locale once it is
    deleted, which DescribeBotLocale and a second DeleteBotLocale then answer as not found.
    """
    lex = ctx.client("lexv2-models")
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-localebot-"),
        roleArn=_own_role(ctx),
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _bot_gone(ctx, lex, bot_id))
    status = _until(
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        _bounded(ctx, _PHASE_WAIT_S),
        "the bot leaving Creating",
    )
    assert status == "Available", f"the bot settled at {status!r}, expected 'Available'"

    for locale_id, text in _DESCRIPTIONS.items():
        lex.create_bot_locale(
            botId=bot_id,
            botVersion="DRAFT",
            localeId=locale_id,
            description=text,
            nluIntentConfidenceThreshold=0.5,
        )
        settled = _until(
            lambda lid=locale_id: lex.describe_bot_locale(
                botId=bot_id, botVersion="DRAFT", localeId=lid
            )["botLocaleStatus"],
            lambda s: s != "Creating",
            _bounded(ctx, _PHASE_WAIT_S),
            f"locale {locale_id} leaving Creating",
        )
        assert settled == "NotBuilt", f"locale {locale_id} settled at {settled!r}, expected 'NotBuilt'"

    rows, echoes = _until(
        lambda: _summaries(lex, bot_id),
        lambda got: {r["localeId"] for r in got[0]} == set(_DESCRIPTIONS),
        _bounded(ctx, 60),
        "ListBotLocales serving both locales",
    )
    assert echoes == {(bot_id, "DRAFT")}, (
        f"ListBotLocales echoed {len(echoes)} (botId, botVersion) pair(s); versions "
        f"{sorted(v for _, v in echoes)!r}, expected only DRAFT of this bot"
    )
    by_id = {r["localeId"]: r for r in rows}
    assert len(rows) == 2, f"ListBotLocales served {len(rows)} rows for two locales: {rows!r}"
    names = {lid: r["localeName"] for lid, r in by_id.items()}
    assert names == {"en_US": "English (US)", "en_GB": "English (GB)"}, (
        f"ListBotLocales named the locales {names!r}"
    )
    for locale_id, text in _DESCRIPTIONS.items():
        row = by_id[locale_id]
        assert row["description"] == text, (
            f"locale {locale_id} lists description {row.get('description')!r}, expected {text!r}"
        )
        assert row["botLocaleStatus"] == "NotBuilt", (
            f"locale {locale_id} lists status {row['botLocaleStatus']!r}, expected 'NotBuilt'"
        )

    descending, _ = _summaries(
        lex, bot_id, sortBy={"attribute": "BotLocaleName", "order": "Descending"}
    )
    order = [r["localeName"] for r in descending]
    assert order == ["English (US)", "English (GB)"], (
        f"sorting by locale name descending served {order!r}"
    )

    ascending, _ = _summaries(
        lex, bot_id, sortBy={"attribute": "BotLocaleName", "order": "Ascending"}
    )
    order = [r["localeName"] for r in ascending]
    assert order == ["English (GB)", "English (US)"], (
        f"sorting by locale name ascending served {order!r}"
    )

    filtered, _ = _summaries(
        lex,
        bot_id,
        filters=[{"name": "BotLocaleName", "values": ["English (GB)"], "operator": "EQ"}],
    )
    assert [r["localeId"] for r in filtered] == ["en_GB"], (
        f"filtering on locale name 'English (GB)' served {[r['localeId'] for r in filtered]!r}"
    )

    lex.delete_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_GB")
    remaining, _ = _until(
        lambda: _summaries(lex, bot_id),
        lambda got: [r["localeId"] for r in got[0]] == ["en_US"],
        _bounded(ctx, _PHASE_WAIT_S),
        "ListBotLocales dropping the deleted en_GB locale",
    )
    assert remaining[0]["description"] == _DESCRIPTIONS["en_US"], (
        f"the surviving locale lists description {remaining[0].get('description')!r}"
    )
    _until(
        lambda: _locale_state(lex, bot_id, "en_GB"),
        lambda s: s is None,
        _bounded(ctx, _PHASE_WAIT_S),
        "DescribeBotLocale no longer finding en_GB",
    )
    got = _rejection(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_GB")
    )
    assert got == (
        "ResourceNotFoundException",
        "Failed to retrieve resource since it does not exist",
    ), f"describing the deleted en_GB locale gave {got!r}"
    got = _rejection(
        lambda: lex.delete_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_GB")
    )
    assert got == (
        "PreconditionFailedException",
        "Failed to retrieve resource since it does not exist",
    ), f"deleting the en_GB locale a second time gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
