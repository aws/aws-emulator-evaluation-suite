"""deploy-rotationschedule-replacement-onto-missing-secret-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-rotationschedule-replacement-onto-missing-secret-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_OVER = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}

# A schedule that does not rotate at once only runs testSecret, which this answers.
_SRC = "def go(event, context):\n    return event.get('Step')\n"


def _stack_body(own: str, other: str, target: dict) -> str:
    """Two secrets and a schedule whose SecretId is ``target`` (a Ref or a literal name)."""
    def secret(name: str) -> dict:
        return {"Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": name, "SecretString": "{\"user\":\"svc\"}"}}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            # The role carries no policy, so no log group is ever written.
            "GoRole": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                               "Principal": {"Service": "lambda.amazonaws.com"}}],
            }}},
            "Go": {"Type": "AWS::Lambda::Function", "Properties": {
                "Runtime": "python3.13", "Handler": "index.go", "Timeout": 10,
                "Role": {"Fn::GetAtt": ["GoRole", "Arn"]}, "Code": {"ZipFile": _SRC},
            }},
            "GoAllow": {"Type": "AWS::Lambda::Permission", "Properties": {
                "FunctionName": {"Ref": "Go"}, "Action": "lambda:InvokeFunction",
                "Principal": "secretsmanager.amazonaws.com",
                "SourceAccount": {"Ref": "AWS::AccountId"},
            }},
            "Own": secret(own),
            "Other": secret(other),
            "Plan": {
                "Type": "AWS::SecretsManager::RotationSchedule",
                "DependsOn": ["GoAllow", "Own", "Other"],
                "Properties": {
                    "SecretId": target,
                    "RotationLambdaARN": {"Fn::GetAtt": ["Go", "Arn"]},
                    "RotationRules": {"AutomaticallyAfterDays": 90},
                    "RotateImmediatelyOnUpdate": False,
                },
            },
        },
        "Outputs": {"OwnArn": {"Value": {"Ref": "Own"}},
                    "OtherArn": {"Value": {"Ref": "Other"}},
                    "GoArn": {"Value": {"Fn::GetAtt": ["Go", "Arn"]}}},
    })


def _until(cf, stack_id: str, done: set, cap_s: float = 600) -> str:
    """The first status in ``done`` DescribeStacks reports; raise after ``cap_s``."""
    stop = time.monotonic() + cap_s
    while True:
        st = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if st in done:
            return st
        if time.monotonic() > stop:
            raise AssertionError(f"stack sat at {st!r} beyond {cap_s:.0f}s")
        time.sleep(2)


def _delete(cf, stack_id: str) -> None:
    """Delete after the stack settles and wait it out; anything but DELETE_COMPLETE raises."""
    if _until(cf, stack_id, _OVER) == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    st = _until(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    assert st == "DELETE_COMPLETE", f"stack delete reached {st!r}"


def _secret_arn_shape(ctx, name: str) -> re.Pattern:
    """A Secrets Manager ARN: this Region and account, the name, a dash and 6 random characters."""
    return re.compile(rf"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:"
                      rf"{re.escape(name)}-[A-Za-z0-9]{{6}}")


def _rotation(sm, arn: str) -> tuple:
    d = sm.describe_secret(SecretId=arn)
    return bool(d.get("RotationEnabled")), d.get("RotationLambdaARN")


def _plan_id(cf, stack_id: str) -> str:
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Plan"
    )["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Repointing a RotationSchedule's SecretId at a secret that does not exist fails and the
    update rolls back to the schedule on the original secret; repointing it at a real one works.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-rotationschedule.html
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    stack = ctx.unique_name("sim2real-xsvc-rsmiss")
    own = ctx.unique_name("sim2real-xsvc-rsmiss-o")
    other = ctx.unique_name("sim2real-xsvc-rsmiss-t")
    # Never created anywhere: a fresh name the account cannot hold.
    missing = ctx.unique_name("sim2real-xsvc-rsmiss-none")

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_stack_body(own, other, {"Ref": "Own"}),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete(cf, sid))
    st = _until(cf, stack_id, _OVER)
    assert st == "CREATE_COMPLETE", f"create reached {st!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    own_arn, other_arn, go_arn = out["OwnArn"], out["OtherArn"], out["GoArn"]
    for name, arn in ((own, own_arn), (other, other_arn)):
        assert _secret_arn_shape(ctx, name).fullmatch(arn), f"Ref of secret {name}: {arn!r}"
    assert own_arn != other_arn, "both secrets share one ARN"
    go_shape = rf"arn:aws:lambda:{ctx.region}:{ctx.account}:function:[A-Za-z0-9_-]{{1,64}}"
    assert re.fullmatch(go_shape, go_arn), f"function GetAtt Arn: {go_arn!r}"
    assert _rotation(sm, own_arn) == (True, go_arn), f"own: {_rotation(sm, own_arn)!r}"
    assert _plan_id(cf, stack_id) == own_arn, f"schedule id {_plan_id(cf, stack_id)!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(own, other, missing),
                    Capabilities=["CAPABILITY_IAM"])
    st = _until(cf, stack_id, _OVER)
    events = cf.describe_stack_events(StackName=stack_id)["StackEvents"]
    failed = [(e["LogicalResourceId"], e["ResourceStatus"]) for e in events
              if e["ResourceStatus"].endswith("_FAILED")]
    assert st == "UPDATE_ROLLBACK_COMPLETE", f"update reached {st!r}; failed {failed!r}"
    assert failed == [("Plan", "UPDATE_FAILED")], f"failed rows {failed!r}"
    # The replacement never took: the schedule is still the one on the original secret.
    assert _plan_id(cf, stack_id) == own_arn, f"schedule id {_plan_id(cf, stack_id)!r}"
    assert _rotation(sm, own_arn) == (True, go_arn), f"own: {_rotation(sm, own_arn)!r}"
    assert _rotation(sm, other_arn)[0] is False, f"other: {_rotation(sm, other_arn)!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(own, other, {"Ref": "Other"}),
                    Capabilities=["CAPABILITY_IAM"])
    st = _until(cf, stack_id, _OVER)
    assert st == "UPDATE_COMPLETE", f"repoint to a real secret reached {st!r}"
    assert _plan_id(cf, stack_id) == other_arn, f"schedule id {_plan_id(cf, stack_id)!r}"
    assert _rotation(sm, other_arn) == (True, go_arn), f"other: {_rotation(sm, other_arn)!r}"
    assert _rotation(sm, own_arn)[0] is False, f"own: {_rotation(sm, own_arn)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
