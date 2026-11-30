"""cfn-alarm-tag-update-applied-in-place."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-alarm-tag-update-applied-in-place"
GROUP = "deploy_functional"
SERVICES = ['cloudformation', 'cloudwatch']



@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing an AWS::CloudWatch::Alarm's Tags in a stack update retags the same alarm in place.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-alarm.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    stack = ctx.unique_name("sim2real-cfntag-")
    alarm = stack + "-errors"

    def template(team, extra):
        tags_ = [{"Key": "team", "Value": team}] + ([{"Key": "tier", "Value": "gold"}] if extra else [])
        return json.dumps({"Resources": {"Alarm": {"Type": "AWS::CloudWatch::Alarm", "Properties": {
            "AlarmName": alarm, "Namespace": stack, "MetricName": "Errors", "Statistic": "Sum",
            "Period": 60, "EvaluationPeriods": 1, "Threshold": 1, "ComparisonOperator": "GreaterThanThreshold",
            "ActionsEnabled": False, "Tags": tags_}}}})

    def user_tags():
        arn = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["AlarmArn"]
        return {t["Key"]: t["Value"] for t in cw.list_tags_for_resource(ResourceARN=arn)["Tags"]
                if not t["Key"].startswith("aws:")}

    cf.create_stack(StackName=stack, TemplateBody=template("payments", True))
    ctx.on_cleanup(lambda s=stack: _delete_stack(cf, s))
    assert _wait_terminal(cf, stack) == "CREATE_COMPLETE", "the alarm stack did not create"
    assert user_tags() == {"team": "payments", "tier": "gold"}, f"created alarm tags are {user_tags()!r}"
    arn_before = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["AlarmArn"]
    cf.update_stack(StackName=stack, TemplateBody=template("checkout", False))
    status = _wait_terminal(cf, stack)
    assert status == "UPDATE_COMPLETE", f"the tag-only update ended in {status!r}"
    arn_after = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["AlarmArn"]
    assert arn_after == arn_before, f"a tag change must not replace the alarm: {arn_before!r} -> {arn_after!r}"
    assert user_tags() == {"team": "checkout"}, (
        f"after the update the alarm must carry only team=checkout, got {user_tags()!r}"
    )


_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED", "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED", "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED",
}


def _wait_terminal(cf, name, timeout_s=300):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = cf.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        if last in _TERMINAL:
            return last
        time.sleep(3)
    raise AssertionError(f"stack {name} reached no terminal status within {timeout_s}s (last={last!r})")


def _delete_stack(cf, name):
    """Delete the stack and wait; a stack already gone is fine, a failed delete raises."""
    try:
        cf.delete_stack(StackName=name)
        status = _wait_terminal(cf, name)
    except ClientError as exc:
        if "does not exist" in exc.response["Error"]["Message"]:
            return
        raise
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {name} delete ended in {status!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
