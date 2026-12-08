"""deploy-cfn-lex-bot-alias-keeps-its-version-from-a-direct-delete-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lex-bot-alias-keeps-its-version-from-a-direct-delete-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lexv2-models"]

_LOCALE = "en_US"
_MISSING = ("ResourceNotFoundException", "Failed to retrieve resource since it does not exist")
_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _wait_s(ctx, wanted: float) -> float:
    """``wanted`` seconds, or less when the run's remaining budget is known and smaller."""
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 60.0))


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """Poll the stack every 2 s until it reaches a terminal status, which is returned."""
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str, budget_s: float) -> None:
    """Delete the stack once it is terminal; anything but DELETE_COMPLETE raises."""
    if _settle(cfn, stack_id, budget_s) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, budget_s)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _error(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an answer raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _until_refused(fn, budget_s: float) -> tuple:
    """Poll ``fn`` every 2 s until it raises a ClientError; return its (code, message)."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            answer = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            raise AssertionError(f"still answered after {budget_s:.0f}s: {answer!r}")
        time.sleep(2)


def _drop_version(lex, bot_id: str, version: str, budget_s: float) -> None:
    """Delete a version the check created, retrying every 2 s while Lex is still creating it;
    Lex's answer for one already gone is fine, any other error raises."""
    gone = {_MISSING, ("PreconditionFailedException", _MISSING[1])}
    stop = time.monotonic() + budget_s
    while True:
        try:
            lex.delete_bot_version(botId=bot_id, botVersion=version, skipResourceInUseCheck=True)
            return
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if err in gone:
                return
            pending = err[0] == "ValidationException" and err[1].endswith(" state.")
            if not pending or time.monotonic() > stop:
                raise
        time.sleep(2)


def _version_status(lex, bot_id: str, version: str, budget_s: float) -> str:
    """Poll a new bot version every 2 s while it is unlisted, Creating or Versioning; return the
    status it settles on."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            status = lex.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            status = "Creating"
        if status not in ("Creating", "Versioning"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"version {version} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _template(bot_name: str, alias_name: str) -> str:
    """A built one-locale bot, its version 1 and an alias that serves that version."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "BotRole": {"Type": "AWS::IAM::Role",
                        "Properties": {"AssumeRolePolicyDocument": trust}},
            "Bot": {
                "Type": "AWS::Lex::Bot",
                "Properties": {
                    "Name": bot_name,
                    "RoleArn": {"Fn::GetAtt": ["BotRole", "Arn"]},
                    "DataPrivacy": {"ChildDirected": False},
                    "IdleSessionTTLInSeconds": 300,
                    "AutoBuildBotLocales": True,
                    "BotLocales": [{
                        "LocaleId": _LOCALE,
                        "NluConfidenceThreshold": 0.4,
                        "Intents": [
                            {"Name": "BookTable",
                             "SampleUtterances": [{"Utterance": "book a table for dinner"}]},
                            {"Name": "FallbackIntent",
                             "ParentIntentSignature": "AMAZON.FallbackIntent"},
                        ],
                    }],
                },
            },
            "Version": {
                "Type": "AWS::Lex::BotVersion",
                "Properties": {
                    "BotId": {"Ref": "Bot"},
                    "BotVersionLocaleSpecification": [{
                        "LocaleId": _LOCALE,
                        "BotVersionLocaleDetails": {"SourceBotVersion": "DRAFT"},
                    }],
                },
            },
            "Alias": {
                "Type": "AWS::Lex::BotAlias",
                "Properties": {
                    "BotId": {"Ref": "Bot"},
                    "BotAliasName": alias_name,
                    "BotVersion": {"Fn::GetAtt": ["Version", "BotVersion"]},
                },
            },
        },
        "Outputs": {
            "BotId": {"Value": {"Ref": "Bot"}},
            "BotVersion": {"Value": {"Fn::GetAtt": ["Version", "BotVersion"]}},
            "AliasId": {"Value": {"Fn::GetAtt": ["Alias", "BotAliasId"]}},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Lex DeleteBotVersion without skipResourceInUseCheck refuses the version a stack's
    AWS::Lex::BotAlias serves, leaving version and alias served; the stack's own delete removes
    them all. An unaliased version of the same bot deletes with the identical call.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DeleteBotVersion.html
    """
    cfn = ctx.client("cloudformation")
    lex = ctx.client("lexv2-models")
    stack_name = ctx.unique_name("sim2real-xsvc-lexinuse-")
    bot_name = ctx.unique_name("sim2real-xsvc-lexinuseb-")
    alias_name = ctx.unique_name("sim2real-xsvc-lexinusea-")

    made: dict = {}
    ctx.on_cleanup(lambda: made.get("stack") and _delete_stack(cfn, made["stack"], _wait_s(ctx, 600)))
    made["stack"] = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(bot_name, alias_name),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    stack_id = made["stack"]
    pattern = rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{stack_name}/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, stack_id), f"StackId of unexpected shape: {stack_id!r}"
    created = _settle(cfn, stack_id, _wait_s(ctx, 900))
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    bot_id, alias_id = outputs["BotId"], outputs["AliasId"]
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", bot_id), f"bot id of unexpected shape: {bot_id!r}"
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", alias_id), f"alias id of unexpected shape: {alias_id!r}"
    assert outputs["BotVersion"] == "1", f"the stack's version is {outputs['BotVersion']!r}"

    # Control on the same bot: a version no alias serves is deleted by the identical call.
    spare = lex.create_bot_version(
        botId=bot_id, botVersionLocaleSpecification={_LOCALE: {"sourceBotVersion": "DRAFT"}},
    )["botVersion"]
    ctx.on_cleanup(lambda: _drop_version(lex, bot_id, spare, _wait_s(ctx, 300)))
    assert spare == "2", f"a direct version after the stack's should be 2, got {spare!r}"
    ready = _version_status(lex, bot_id, spare, _wait_s(ctx, 300))
    assert ready == "Available", f"the unaliased version settled {ready!r}"
    accepted = lex.delete_bot_version(botId=bot_id, botVersion=spare)
    assert (accepted["botVersion"], accepted["botStatus"]) == (spare, "Deleting"), (
        f"deleting the unaliased version answered {accepted!r}"
    )
    spare_gone = _until_refused(
        lambda: lex.describe_bot_version(botId=bot_id, botVersion=spare), _wait_s(ctx, 120))
    assert spare_gone == _MISSING, f"the deleted unaliased version reads {spare_gone!r}"

    # The version the stack's alias serves is refused by that same call.
    refused = _error(lambda: lex.delete_bot_version(botId=bot_id, botVersion="1"))
    in_use = ("ConflictException", "Resource in use: Bot version 1 is being used by existing bot alias")
    assert refused == in_use, (
        f"deleting the aliased version answered {refused!r}"
    )
    kept = lex.describe_bot_version(botId=bot_id, botVersion="1")
    assert kept["botStatus"] == "Available", f"the aliased version reads {kept['botStatus']!r}"
    alias = lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    assert (alias["botVersion"], alias["botAliasStatus"]) == ("1", "Available"), (
        f"the alias reads {(alias['botVersion'], alias['botAliasStatus'])!r}"
    )

    # The stack deletes the alias before the version it serves, so its own delete succeeds.
    _delete_stack(cfn, stack_id, _wait_s(ctx, 600))
    bot_gone = _until_refused(lambda: lex.describe_bot(botId=bot_id), _wait_s(ctx, 120))
    assert bot_gone == _MISSING, f"the deleted stack's bot reads {bot_gone!r}"
    alias_gone = _error(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id))
    assert alias_gone == _MISSING, f"the deleted stack's alias reads {alias_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
