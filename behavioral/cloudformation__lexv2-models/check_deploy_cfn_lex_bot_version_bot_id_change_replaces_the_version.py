"""deploy-cfn-lex-bot-version-bot-id-change-replaces-the-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lex-bot-version-bot-id-change-replaces-the-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lexv2-models"]

_LOCALE = "en_US"
_NOT_FOUND = ("ResourceNotFoundException", "Failed to retrieve resource since it does not exist")
_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _budget(ctx, default_s: float) -> float:
    """Seconds a wait may use: the default, capped by what the run has left when it says."""
    left = ctx.time_left()
    return default_s if left is None else max(30.0, min(default_s, left - 60.0))


def _stack_status(cfn, stack_id: str, until: set, budget_s: float) -> str:
    """Read the stack every 2 s until its status is one of ``until``; raise past the budget."""
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in until:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str, budget_s: float) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other ending raises."""
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status not in _SETTLED:
        _stack_status(cfn, stack_id, _SETTLED, budget_s)
    cfn.delete_stack(StackName=stack_id)
    final = _stack_status(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, budget_s)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _physical(cfn, stack_id: str, logical: str) -> str:
    row = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return row["StackResourceDetail"]["PhysicalResourceId"]


def _numbered_versions(lex, bot_id: str) -> list[str]:
    """Every published (non-DRAFT) version Lex lists for the bot, sorted."""
    found: list[str] = []
    kwargs = {"botId": bot_id}
    while True:
        page = lex.list_bot_versions(**kwargs)
        found += [v["botVersion"] for v in page["botVersionSummaries"] if v["botVersion"] != "DRAFT"]
        if not page.get("nextToken"):
            return sorted(found)
        kwargs["nextToken"] = page["nextToken"]


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {result!r}")


def _gone(fn, budget_s: float) -> tuple:
    """Poll ``fn`` every 2 s until it is refused; return that refusal's (code, message)."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            raise AssertionError(f"still served after {budget_s:.0f}s: {result!r}")
        time.sleep(2)


def _bot(name: str) -> dict:
    return {
        "Type": "AWS::Lex::Bot",
        "Properties": {
            "Name": name,
            "RoleArn": {"Fn::GetAtt": ["LexRole", "Arn"]},
            "DataPrivacy": {"ChildDirected": False},
            "IdleSessionTTLInSeconds": 120,
            "AutoBuildBotLocales": True,
            "BotLocales": [{
                "LocaleId": _LOCALE,
                "NluConfidenceThreshold": 0.5,
                "Intents": [
                    {"Name": "CheckWeather",
                     "SampleUtterances": [{"Utterance": "what is the weather today"}]},
                    {"Name": "FallbackIntent", "ParentIntentSignature": "AMAZON.FallbackIntent"},
                ],
            }],
        },
    }


def _template(first: str, second: str, version_of: str) -> str:
    """Two built bots and one version of ``version_of`` (the logical id of one of them)."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "LexRole": {"Type": "AWS::IAM::Role",
                        "Properties": {"AssumeRolePolicyDocument": trust}},
            "FirstBot": _bot(first),
            "SecondBot": _bot(second),
            "Version": {
                "Type": "AWS::Lex::BotVersion",
                "Properties": {
                    "BotId": {"Ref": version_of},
                    "BotVersionLocaleSpecification": [{
                        "LocaleId": _LOCALE,
                        "BotVersionLocaleDetails": {"SourceBotVersion": "DRAFT"},
                    }],
                },
            },
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing an AWS::Lex::BotVersion at another bot replaces it: the change set marks BotId
    as always recreating, the new bot gets version 1 and the old bot's version 1 is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lex-botversion.html
    """
    cfn = ctx.client("cloudformation")
    lex = ctx.client("lexv2-models")
    stack_name = ctx.unique_name("sim2real-xsvc-lexrepl-")
    first = ctx.unique_name("sim2real-xsvc-lexrepla-")
    second = ctx.unique_name("sim2real-xsvc-lexreplb-")

    holder: dict = {}
    ctx.on_cleanup(lambda: holder.get("id") and _remove_stack(cfn, holder["id"], _budget(ctx, 600)))
    holder["id"] = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(first, second, "FirstBot"),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    stack_id = holder["id"]
    shape = rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{stack_name}/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, stack_id), (
        f"CreateStack returned a StackId of unexpected shape: {stack_id!r}"
    )
    created = _stack_status(cfn, stack_id, _SETTLED, _budget(ctx, 600))
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"

    first_id = _physical(cfn, stack_id, "FirstBot")
    second_id = _physical(cfn, stack_id, "SecondBot")
    assert len(first_id) == 10 and first_id.isalnum(), f"bot id shape: {first_id!r}"
    assert len(second_id) == 10 and second_id.isalnum(), f"bot id shape: {second_id!r}"
    before = _physical(cfn, stack_id, "Version")
    assert before == f"{first_id}|1", f"version physical id {before!r}, expected the first bot's 1"
    assert _numbered_versions(lex, first_id) == ["1"], "the first bot should hold version 1"
    assert _numbered_versions(lex, second_id) == [], "the second bot should hold no version yet"

    change_set = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-xsvc-lexcs-"),
        TemplateBody=_template(first, second, "SecondBot"), Capabilities=["CAPABILITY_IAM"],
        ChangeSetType="UPDATE",
    )["Id"]
    stop = time.monotonic() + _budget(ctx, 120)
    while True:
        described = cfn.describe_change_set(ChangeSetName=change_set)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        assert time.monotonic() < stop, f"change set still {described['Status']!r}"
        time.sleep(2)
    assert described["Status"] == "CREATE_COMPLETE", f"change set ended {described['Status']!r}"
    changes = [c["ResourceChange"] for c in described["Changes"]]
    assert [c["LogicalResourceId"] for c in changes] == ["Version"], (
        f"only the version should change; the change set lists {changes!r}"
    )
    change = changes[0]
    assert (change["Action"], change["Replacement"]) == ("Modify", "True"), (
        f"expected a replacing Modify, got {(change['Action'], change['Replacement'])!r}"
    )
    targets = [(d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"]["RequiresRecreation"])
               for d in change["Details"]]
    assert ("Properties", "BotId", "Always") in targets, (
        f"BotId should be listed as always recreating; details carry {targets!r}"
    )

    cfn.execute_change_set(ChangeSetName=change_set)
    updated = _stack_status(cfn, stack_id, _SETTLED, _budget(ctx, 600))
    assert updated == "UPDATE_COMPLETE", f"stack update ended {updated!r}"

    after = _physical(cfn, stack_id, "Version")
    assert after == f"{second_id}|1", f"version physical id {after!r}, expected the second bot's 1"
    served = lex.describe_bot_version(botId=second_id, botVersion="1")
    assert (served["botId"], served["botStatus"]) == (second_id, "Available"), (
        f"the second bot's version 1 reads {(served['botId'], served['botStatus'])!r}"
    )
    old = _gone(lambda: lex.describe_bot_version(botId=first_id, botVersion="1"), _budget(ctx, 120))
    assert old == _NOT_FOUND, f"the replaced version should be not found, got {old!r}"
    assert _numbered_versions(lex, first_id) == [], "the first bot should hold no version after"
    assert lex.describe_bot(botId=first_id)["botName"] == first, "the first bot itself must stay"

    _remove_stack(cfn, stack_id, _budget(ctx, 600))
    for bot_id in (first_id, second_id):
        got = _gone(lambda b=bot_id: lex.describe_bot(botId=b), _budget(ctx, 120))
        assert got == _NOT_FOUND, f"a deleted stack's bot should be not found, got {got!r}"
    got = _refusal(lambda: lex.describe_bot_version(botId=second_id, botVersion="1"))
    assert got == _NOT_FOUND, f"deleted stack's version should be not found, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
