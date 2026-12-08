"""deploy-lex-resource-policy-new-resource-arn-replaces-the-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lex-resource-policy-new-resource-arn-replaces-the-policy"
GROUP = "deploy"
SERVICES = ["cloudformation", "lexv2-models"]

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


def _template(attach_to: str) -> str:
    """Two bots and one resource policy on the bot named by ``attach_to``."""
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
        "Parameters": {"First": {"Type": "String"}, "Second": {"Type": "String"}},
        "Resources": {
            "LexRole": {"Type": "AWS::IAM::Role",
                        "Properties": {"AssumeRolePolicyDocument": _LEX_TRUST}},
            "FirstBot": {**bot, "Properties": {**bot["Properties"], "Name": {"Ref": "First"}}},
            "SecondBot": {**bot, "Properties": {**bot["Properties"], "Name": {"Ref": "Second"}}},
            "BotPolicy": {
                "Type": "AWS::Lex::ResourcePolicy",
                "Properties": {
                    "ResourceArn": {"Fn::GetAtt": [attach_to, "Arn"]},
                    "Policy": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": "OwnAccountMayDescribe",
                            "Effect": "Allow",
                            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                            "Action": "lex:DescribeBot",
                            "Resource": {"Fn::GetAtt": [attach_to, "Arn"]},
                        }],
                    },
                },
            },
        },
        "Outputs": {
            "FirstArn": {"Value": {"Fn::GetAtt": ["FirstBot", "Arn"]}},
            "SecondArn": {"Value": {"Fn::GetAtt": ["SecondBot", "Arn"]}},
        },
    })


def _policy_or_code(lex, arn: str):
    """The bot's resource-policy record, or the error code Lex answers for it."""
    try:
        return lex.describe_resource_policy(resourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _until(read, settled, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AWS::Lex::ResourcePolicy ResourceArn is create-only: pointing it at another bot is planned and
    run as a replacement, so Lex drops the first bot's policy and holds one on the second bot.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lex-resourcepolicy.html
    """
    cfn = ctx.client("cloudformation")
    lex = ctx.client("lexv2-models")
    stack_name = ctx.unique_name("sim2real-xsvc-lexrp-")
    params = [{"ParameterKey": "First", "ParameterValue": ctx.unique_name("sim2real-xsvc-one-")},
              {"ParameterKey": "Second", "ParameterValue": ctx.unique_name("sim2real-xsvc-two-")}]

    made: dict = {}
    ctx.on_cleanup(lambda: made.get("id") and _remove_stack(cfn, made["id"]))
    made["id"] = cfn.create_stack(StackName=stack_name, TemplateBody=_template("FirstBot"),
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
    first_arn, second_arn = outputs["FirstArn"], outputs["SecondArn"]
    for arn in (first_arn, second_arn):
        assert re.fullmatch(rf"arn:aws[a-z-]*:lex:{ctx.region}:{ctx.account}:bot/[0-9A-Z]{{10}}", arn), (
            f"a bot Arn output has the shape {arn!r}"
        )
    old_physical = _physical(cfn, stack_id, "BotPolicy")
    # The policy's physical id is the ARN of the bot it is attached to, suffixed /ResourcePolicy.
    assert old_physical == f"{first_arn}/ResourcePolicy", (
        f"the deployed policy's physical id has the shape {old_physical!r}"
    )
    before = lex.describe_resource_policy(resourceArn=first_arn)
    assert before["resourceArn"] == first_arn, "the deployed policy sits on another resource"

    # Plan the move first: the change set must call it a replacement caused by ResourceArn.
    change_name = ctx.unique_name("sim2real-xsvc-move-")
    change_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=change_name, ChangeSetType="UPDATE",
        TemplateBody=_template("SecondBot"), Parameters=params, Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    plan = _until(lambda: cfn.describe_change_set(ChangeSetName=change_id, StackName=stack_id),
                  lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), "the change set",
                  _budget(ctx, 180.0))
    assert plan["Status"] == "CREATE_COMPLETE", f"the change set ended {plan['Status']!r}"
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in plan["Changes"]}
    assert set(changes) == {"BotPolicy"}, f"the move changes {sorted(changes)!r}, expected BotPolicy only"
    move = changes["BotPolicy"]
    assert (move["Action"], move["Replacement"]) == ("Modify", "True"), (
        f"the planned change is action/replacement {(move['Action'], move['Replacement'])!r}"
    )
    recreation = {d["Target"]["Name"]: d["Target"]["RequiresRecreation"] for d in move["Details"]
                  if d["Target"]["Attribute"] == "Properties"}
    assert recreation.get("ResourceArn") == "Always", (
        f"the plan's property recreation is {recreation!r}, expected ResourceArn: Always"
    )

    cfn.execute_change_set(ChangeSetName=change_id, StackName=stack_id)
    updated = _stack_status(cfn, stack_id, _budget(ctx, 600.0))
    assert updated == "UPDATE_COMPLETE", f"the replacement update ended {updated!r}"
    new_physical = _physical(cfn, stack_id, "BotPolicy")
    assert new_physical == f"{second_arn}/ResourcePolicy", (
        f"after the replacement the policy's physical id has the shape {new_physical!r}"
    )

    gone = _until(lambda: _policy_or_code(lex, first_arn), lambda r: isinstance(r, str),
                  "the first bot's policy removal", _budget(ctx, 90.0))
    assert gone == "ResourceNotFoundException", f"the first bot's policy read answered {gone!r}"
    try:
        lex.describe_resource_policy(resourceArn=first_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("the first bot still answers with a resource policy")
    assert got == ("ResourceNotFoundException",
                   f"There is no policy for resourceArn {first_arn}. Create a resource-based policy "
                   "and try your request again."), f"the first bot's policy read answered {got!r}"

    after = lex.describe_resource_policy(resourceArn=second_arn)
    assert after["resourceArn"] == second_arn, "the replacement policy sits on another resource"
    statements = json.loads(after["policy"])["Statement"]
    assert [(s["Sid"], s["Action"], s["Resource"]) for s in statements] == [
        ("OwnAccountMayDescribe", "lex:DescribeBot", second_arn)], (
        f"the second bot's policy holds {[(s.get('Sid'), s.get('Action')) for s in statements]!r}"
    )
    bot_ids = {arn.rsplit("/", 1)[1] for arn in (first_arn, second_arn)}
    for bot_id in sorted(bot_ids):
        status = lex.describe_bot(botId=bot_id)["botStatus"]
        assert status == "Available", f"a bot reads {status!r} after the policy moved"

    _remove_stack(cfn, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
