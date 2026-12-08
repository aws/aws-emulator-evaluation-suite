"""deploy-lex-resource-policy-moved-to-unknown-bot-rejected-keeping-the-original."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lex-resource-policy-moved-to-unknown-bot-rejected-keeping-the-original"
GROUP = "deploy"
SERVICES = ["cloudformation", "lexv2-models"]

# Shape-valid bot id no CreateBot issued: Lex ids are ten upper-case letters and digits.
_UNKNOWN_BOT = "ZZZZZZZZZZ"
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_LEX_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by what the runner leaves this check, keeping room for teardown."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(5.0, min(want_s, left - 120.0))


def _stack_status(cfn, stack_id: str, budget_s: float) -> str:
    """Poll the stack until it reaches a settled status and return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"the stack is still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and raise unless it reaches DELETE_COMPLETE."""
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _stack_status(cfn, stack_id, 600.0)
    cfn.delete_stack(StackName=stack_id)
    final = _stack_status(cfn, stack_id, 600.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"the stack delete ended {final!r}")


def _physical(cfn, stack_id: str, logical: str) -> str:
    row = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return row["StackResourceDetail"]["PhysicalResourceId"]


def _template(target_arn: str | None = None) -> str:
    """Two bots and a resource policy on the first; ``target_arn`` points the policy at that ARN."""
    target = target_arn if target_arn else {"Fn::GetAtt": ["Bot", "Arn"]}
    bot = {
        "Type": "AWS::Lex::Bot",
        "Properties": {
            "RoleArn": {"Fn::GetAtt": ["LexRole", "Arn"]},
            "DataPrivacy": {"ChildDirected": False},
            "IdleSessionTTLInSeconds": 300,
        },
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"BotName": {"Type": "String"}, "SpareName": {"Type": "String"}},
        "Resources": {
            "LexRole": {"Type": "AWS::IAM::Role",
                        "Properties": {"AssumeRolePolicyDocument": _LEX_TRUST}},
            "Bot": {**bot, "Properties": {**bot["Properties"], "Name": {"Ref": "BotName"}}},
            "SpareBot": {**bot, "Properties": {**bot["Properties"], "Name": {"Ref": "SpareName"}}},
            "BotPolicy": {
                "Type": "AWS::Lex::ResourcePolicy",
                "Properties": {
                    "ResourceArn": target,
                    "Policy": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": "FirstGrant",
                            "Effect": "Allow",
                            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                            "Action": "lex:DescribeBot",
                            "Resource": target,
                        }],
                    },
                },
            },
        },
        "Outputs": {
            "BotArn": {"Value": {"Fn::GetAtt": ["Bot", "Arn"]}},
            "SpareArn": {"Value": {"Fn::GetAtt": ["SpareBot", "Arn"]}},
        },
    })


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _sids(record: dict) -> list[str]:
    return [s["Sid"] for s in json.loads(record["policy"])["Statement"]]


def _until(read, settled, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _policy_or_refusal(lex, arn: str):
    """The bot's resource-policy record, or the ``(code, message)`` Lex refuses the read with."""
    try:
        return lex.describe_resource_policy(resourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving an AWS::Lex::ResourcePolicy to a bot ARN that does not exist rolls the update back and
    leaves the original policy on its bot unchanged; the same update naming a bot that exists
    replaces the policy onto that bot.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lex-resourcepolicy.html
    """
    cfn = ctx.client("cloudformation")
    lex = ctx.client("lexv2-models")
    stack_name = ctx.unique_name("sim2real-xsvc-lexrpneg-")
    params = [{"ParameterKey": "BotName", "ParameterValue": ctx.unique_name("sim2real-xsvc-bot-")},
              {"ParameterKey": "SpareName", "ParameterValue": ctx.unique_name("sim2real-xsvc-spare-")}]

    made: dict = {}
    ctx.on_cleanup(lambda: made.get("id") and _remove_stack(cfn, made["id"]))
    made["id"] = cfn.create_stack(StackName=stack_name, TemplateBody=_template(),
                                  Parameters=params, Capabilities=["CAPABILITY_IAM"],
                                  Tags=[{"Key": "sim2real", "Value": stack_name}])["StackId"]
    stack_id = made["id"]
    assert re.fullmatch(r"arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/.+", stack_id), (
        f"CreateStack returned StackId {stack_id!r}"
    )
    created = _stack_status(cfn, stack_id, _budget(ctx, 600.0))
    assert created == "CREATE_COMPLETE", f"the stack create ended {created!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    bot_arn, spare_arn = outputs["BotArn"], outputs["SpareArn"]
    for arn in (bot_arn, spare_arn):
        assert re.fullmatch(rf"arn:aws[a-z-]*:lex:{ctx.region}:{ctx.account}:bot/[0-9A-Z]{{10}}", arn), (
            f"a bot Arn output has the shape {arn!r}"
        )
    unknown_arn = bot_arn.rsplit("/", 1)[0] + "/" + _UNKNOWN_BOT
    original_physical = _physical(cfn, stack_id, "BotPolicy")
    # The policy's physical id is the ARN of the bot it is attached to, suffixed /ResourcePolicy.
    assert original_physical == f"{bot_arn}/ResourcePolicy", (
        f"the deployed policy's physical id has the shape {original_physical!r}"
    )
    original = lex.describe_resource_policy(resourceArn=bot_arn)
    assert _sids(original) == ["FirstGrant"], f"the deployed policy holds {_sids(original)!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(unknown_arn),
                     Parameters=params, Capabilities=["CAPABILITY_IAM"])
    refused = _stack_status(cfn, stack_id, _budget(ctx, 600.0))
    assert refused == "UPDATE_ROLLBACK_COMPLETE", f"the move to an unknown bot ended {refused!r}"
    rows = [e for e in cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
            if e["LogicalResourceId"] == "BotPolicy" and e["ResourceStatus"].endswith("_FAILED")]
    assert [e["ResourceStatus"] for e in rows] == ["UPDATE_FAILED"], (
        f"the policy's failed events are {[e['ResourceStatus'] for e in rows]!r}, expected one "
        "UPDATE_FAILED"
    )

    kept = lex.describe_resource_policy(resourceArn=bot_arn)
    assert (kept["revisionId"], _sids(kept)) == (original["revisionId"], ["FirstGrant"]), (
        f"after the rollback the bot's policy is {(kept['revisionId'] == original['revisionId'], _sids(kept))!r}"
    )
    assert _physical(cfn, stack_id, "BotPolicy") == original_physical, (
        "the rolled-back stack tracks another physical policy"
    )
    got = _refusal(lambda: lex.describe_resource_policy(resourceArn=unknown_arn))
    assert got == ("ResourceNotFoundException",
                   f"A resource policy can't be retrieved because resource {unknown_arn} doesn't "
                   "exist. Create the resource before creating a policy for it."), (
        f"the unknown bot's policy read answered {got!r}"
    )

    # The twin: the identical update naming a bot that exists replaces the policy onto it.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(spare_arn),
                     Parameters=params, Capabilities=["CAPABILITY_IAM"])
    moved = _stack_status(cfn, stack_id, _budget(ctx, 600.0))
    assert moved == "UPDATE_COMPLETE", f"the move to the existing second bot ended {moved!r}"
    moved_physical = _physical(cfn, stack_id, "BotPolicy")
    assert moved_physical == f"{spare_arn}/ResourcePolicy", (
        f"after the move the policy's physical id has the shape {moved_physical!r}"
    )
    held = _until(lambda: _policy_or_refusal(lex, spare_arn), lambda r: isinstance(r, dict),
                  "the second bot's policy", _budget(ctx, 90.0))
    assert (held["resourceArn"], _sids(held)) == (spare_arn, ["FirstGrant"]), (
        f"the second bot's policy holds {_sids(held)!r}"
    )
    dropped = _until(lambda: _policy_or_refusal(lex, bot_arn), lambda r: isinstance(r, tuple),
                     "the first bot's policy removal", _budget(ctx, 90.0))
    assert dropped == ("ResourceNotFoundException",
                       f"There is no policy for resourceArn {bot_arn}. Create a resource-based "
                       "policy and try your request again."), (
        f"the first bot's policy read answered {dropped!r}"
    )

    _remove_stack(cfn, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
