"""cfn-events-rule-carries-its-declared-and-stack-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-events-rule-carries-its-declared-and-stack-tags"
GROUP = "deploy"
SERVICES = ['cloudformation', 'events']


def _wait_stack(cfn, name: str, *, budget_s: float = 600.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        assert time.monotonic() < deadline, f"stack {name} still {stack['StackStatus']!r} after {budget_s}s"
        time.sleep(5)


def _delete_stack(cfn, name: str) -> None:
    cfn.delete_stack(StackName=name)
    deadline = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in exc.response["Error"].get("Message", ""):
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        assert status != "DELETE_FAILED", f"stack {name} ended DELETE_FAILED"
        assert time.monotonic() < deadline, f"stack {name} still {status!r} after 600s"
        time.sleep(5)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::Events::Rule declaring Tags, in a stack with its own tags, carries both the declared
    and the propagated stack tag on the rule EventBridge reports, alongside its pattern and state.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-events-rule.html
    """
    cfn = ctx.client("cloudformation")
    events = ctx.client("events")
    source = ctx.unique_name("sim2real.cfntags.")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Rule": {"Type": "AWS::Events::Rule", "Properties": {
            "EventPattern": {"source": [source]}, "State": "ENABLED",
            "Tags": [{"Key": "team", "Value": "payments"}]}}},
        "Outputs": {"RuleArn": {"Value": {"Fn::GetAtt": ["Rule", "Arn"]}},
                    "RuleName": {"Value": {"Ref": "Rule"}}},
    }
    stack = ctx.unique_name("sim2real-behav-stk-")
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template),
                     Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "cost-center", "Value": "cc-42"}])
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    done = _wait_stack(cfn, stack)
    assert done["StackStatus"] == "CREATE_COMPLETE", f"stack ended {done['StackStatus']!r}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in done["Outputs"]}

    rule = events.describe_rule(Name=outputs["RuleName"])
    assert (rule["Arn"], rule["State"], json.loads(rule["EventPattern"])) == (
        outputs["RuleArn"], "ENABLED", {"source": [source]}), f"the deployed rule is {rule!r}"

    tags_ = {t["Key"]: t["Value"] for t in events.list_tags_for_resource(ResourceARN=outputs["RuleArn"])["Tags"]}
    assert tags_.get("team") == "payments", (
        f"ListTagsForResource on the stack's rule returned {tags_!r}; the template's Tags "
        f"[team=payments] must be on the rule"
    )
    assert tags_.get("cost-center") == "cc-42", (
        f"ListTagsForResource on the stack's rule returned {tags_!r}; the stack tag cost-center=cc-42 "
        f"must propagate to the rule"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
