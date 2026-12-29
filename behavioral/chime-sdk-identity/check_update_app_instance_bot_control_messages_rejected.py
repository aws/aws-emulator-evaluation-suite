"""update-app-instance-bot-control-messages-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-app-instance-bot-control-messages-rejected"
GROUP = "validation"
SERVICES = ["chime-sdk-identity"]

# The Chime SDK identity API is served only in us-east-1 and eu-central-1, so the check pins
# us-east-1 for every target instead of the run's Region.
_API_REGION = "us-east-1"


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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the update to be refused, but it returned {result!r}")


def _lex(alias_arn: str, responds_to: str) -> dict:
    return {"Lex": {"LexBotAliasArn": alias_arn, "LocaleId": "en_US", "RespondsTo": responds_to}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAppInstanceBot accepts RespondsTo STANDARD_MESSAGES but refuses a control-message
    value with ValidationException, leaving the bot's name, metadata and configuration as the
    last accepted update set them.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_LexConfiguration.html
    """
    chime = ctx.client("chime-sdk-identity", region=_API_REGION)
    instance = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-chime-botupd-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=instance: chime.delete_app_instance(AppInstanceArn=a),
                             "NotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:chime:{_API_REGION}:{ctx.account}:app-instance/[0-9a-f-]{{36}}", instance
    ), "the AppInstanceArn does not name its partition, Region, account and a 36-character id"

    # A well-formed alias ARN in the check's own account; no message is ever sent to the bot.
    alias_arn = f"arn:aws:lex:{_API_REGION}:{ctx.account}:bot-alias/QWERTYUIOP/ASDFGHJKLZ"
    # Each update names its own alias, so a read tells which update's configuration is kept.
    accepted_alias = f"arn:aws:lex:{_API_REGION}:{ctx.account}:bot-alias/QWERTYUIOP/ZXCVBNMLKJ"
    refused_alias = f"arn:aws:lex:{_API_REGION}:{ctx.account}:bot-alias/QWERTYUIOP/POIUYTREWQ"
    bot = chime.create_app_instance_bot(
        AppInstanceArn=instance,
        Name="routing-bot",
        Metadata="created",
        ClientRequestToken=uuid.uuid4().hex,
        Configuration=_lex(alias_arn, "STANDARD_MESSAGES"),
    )["AppInstanceBotArn"]
    ctx.on_cleanup(_teardown(lambda b=bot: chime.delete_app_instance_bot(AppInstanceBotArn=b),
                             "NotFoundException"))
    assert re.fullmatch(rf"{re.escape(instance)}/bot/[0-9a-f-]{{36}}", bot), (
        f"AppInstanceBotArn {bot!r} is not under its AppInstance"
    )

    accepted = chime.update_app_instance_bot(
        AppInstanceBotArn=bot,
        Name="routing-bot-renamed",
        Metadata="first-update",
        Configuration=_lex(accepted_alias, "STANDARD_MESSAGES"),
    )["AppInstanceBotArn"]
    assert accepted == bot, "the accepted update answered for a different bot"
    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(60.0, (900.0 if left is None else left) - 120.0))
    while True:  # the update may reach reads a moment after it returns
        after_ok = chime.describe_app_instance_bot(AppInstanceBotArn=bot)["AppInstanceBot"]
        if after_ok["Configuration"]["Lex"]["LexBotAliasArn"] == accepted_alias or (
            time.monotonic() > deadline
        ):
            break
        time.sleep(1)
    assert (after_ok["Name"], after_ok["Metadata"]) == ("routing-bot-renamed", "first-update"), (
        f"the accepted update did not persist: {(after_ok['Name'], after_ok['Metadata'])!r}"
    )
    accepted_lex = after_ok["Configuration"]["Lex"]
    assert (accepted_lex.get("RespondsTo"), accepted_lex["LexBotAliasArn"]) == (
        "STANDARD_MESSAGES", accepted_alias
    ), "the accepted update did not replace the bot's Lex alias ARN with the one it sent"

    code, message = _refusal(
        lambda: chime.update_app_instance_bot(
            AppInstanceBotArn=bot,
            Name="routing-bot-control",
            Metadata="second-update",
            Configuration=_lex(refused_alias, "CONTROL_MESSAGES"),
        )
    )
    expected = (
        "1 validation error detected: Value 'CONTROL_MESSAGES' at 'configuration.lex.respondsTo' "
        "failed to satisfy constraint: Member must satisfy enum value set: [STANDARD_MESSAGES]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"RespondsTo CONTROL_MESSAGES answered {(code, message)!r}"
    )

    after_refusal = chime.describe_app_instance_bot(AppInstanceBotArn=bot)["AppInstanceBot"]
    assert (after_refusal["Name"], after_refusal["Metadata"]) == (
        "routing-bot-renamed", "first-update"
    ), f"the refused update changed the bot: {(after_refusal['Name'], after_refusal['Metadata'])!r}"
    lex = after_refusal["Configuration"]["Lex"]
    assert (lex.get("RespondsTo"), lex["LexBotAliasArn"]) == (
        "STANDARD_MESSAGES", accepted_alias
    ), (
        "the refused update changed the Lex configuration: RespondsTo "
        f"{lex.get('RespondsTo')!r}, alias ARN kept from the accepted update: "
        f"{lex['LexBotAliasArn'] == accepted_alias!r}, from the refused one: "
        f"{lex['LexBotAliasArn'] == refused_alias!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
