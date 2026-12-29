"""stack-group-naming-the-notification-rule-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-group-naming-the-notification-rule-type-rejected"
GROUP = "cross-service"
SERVICES = ["codestar-notifications", "resource-groups"]

_RULE_TYPE = "AWS::CodeStarNotifications::NotificationRule"
_CREATE_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an accepted call raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {result!r}")


def _body(topic: str, rule: str, marker: str) -> str:
    """An SNS topic and a target-less notification rule on that topic's own stack."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "App": {
                "Type": "AWS::CodeDeploy::Application",
                "Properties": {"ApplicationName": rule, "ComputePlatform": "Server"},
            },
            "Topic": {
                "Type": "AWS::SNS::Topic",
                "Properties": {"TopicName": topic, "Tags": [{"Key": "sim2real", "Value": marker}]},
            },
            "Rule": {
                "Type": _RULE_TYPE,
                "Properties": {
                    "Name": rule,
                    "DetailType": "FULL",
                    "EventTypeIds": ["codedeploy-application-deployment-started"],
                    "Resource": {"Fn::Sub": (
                        "arn:${AWS::Partition}:codedeploy:${AWS::Region}:${AWS::AccountId}"
                        ":application:${App}"
                    )},
                    "Targets": [],
                    "Tags": {"sim2real": marker},
                },
            },
        },
        "Outputs": {"RuleArn": {"Value": {"Ref": "Rule"}}, "TopicArn": {"Value": {"Ref": "Topic"}}},
    })


def _status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _remove_stack(cfn, stack_id: str) -> None:
    """DeleteStack, then raise unless the stack reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 240
    while True:
        status = _status(cfn, stack_id)
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete stopped at {status!r}")
        time.sleep(2)


def _deploy(ctx, cfn, body: str, marker: str) -> str:
    """Create the stack and return its id once CREATE_COMPLETE.

    A rule's first create in an account can be refused while the service sets up its
    service-linked role, so a stack the rule's create rolled back is retried, at most 3 times.
    """
    failed: list = []
    for _ in range(3):
        stack_id = cfn.create_stack(
            StackName=ctx.unique_name("sim2real-xsvc-csnstack-"),
            TemplateBody=body,
            Tags=[{"Key": "sim2real", "Value": marker}],
        )["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
        deadline = time.monotonic() + 300
        while True:
            status = _status(cfn, stack_id)
            if status in _CREATE_DONE or time.monotonic() > deadline:
                break
            time.sleep(2)
        if status == "CREATE_COMPLETE":
            return stack_id
        failed = [
            e["LogicalResourceId"]
            for e in cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
            if e["ResourceStatus"] == "CREATE_FAILED"
        ]
        if status != "ROLLBACK_COMPLETE" or failed != ["Rule"]:
            break
    raise AssertionError(f"stack create ended at {status!r}; failed resources {failed!r}")


def _members(rg, group: str, wanted: str, budget_s: float) -> dict:
    """ARN to type of the group's members, polled until ``wanted`` is among them."""
    deadline = time.monotonic() + budget_s
    while True:
        found = {}
        kwargs = {"Group": group}
        while True:
            page = rg.list_group_resources(**kwargs)
            assert page.get("QueryErrors", []) == [], f"group query errors: {page['QueryErrors']!r}"
            for item in page["Resources"]:
                found[item["Identifier"]["ResourceArn"]] = item["Identifier"]["ResourceType"]
            if not page.get("NextToken"):
                break
            kwargs["NextToken"] = page["NextToken"]
        if wanted in found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s the group lists only types {sorted(found.values())!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack-based group query naming the notification rule type is refused, alone or beside a
    valid type, and no group is made; the same type in a tag-based query is accepted and matches.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    cfn = ctx.client("cloudformation")
    rg = ctx.client("resource-groups")

    marker = ctx.unique_name("sim2real-xsvc-csnrg-")
    topic = ctx.unique_name("sim2real-xsvc-csntopic-")
    rule = ctx.unique_name("sim2real-xsvc-csnrule-")
    stack_id = _deploy(ctx, cfn, _body(topic, rule, marker), marker)
    outputs = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]
    }
    rule_arn, topic_arn = outputs["RuleArn"], outputs["TopicArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:codestar-notifications:{ctx.region}:{ctx.account}:notificationrule/[a-z0-9]+",
        rule_arn,
    ), "the stack's RuleArn output is not a notification rule ARN in this account and Region"
    assert re.fullmatch(rf"arn:[^:]+:sns:{ctx.region}:{ctx.account}:{re.escape(topic)}", topic_arn), (
        "the stack's TopicArn output is not the ARN of the topic it named"
    )

    left = ctx.time_left()
    budget = 180.0 if left is None else max(20.0, min(180.0, left - 120.0))

    def stack_query(types: list) -> dict:
        return {
            "Type": "CLOUDFORMATION_STACK_1_0",
            "Query": json.dumps({"ResourceTypeFilters": types, "StackIdentifier": stack_id}),
        }

    control = ctx.unique_name("sim2real-xsvc-csnokgrp-")
    rg.create_group(Name=control, ResourceQuery=stack_query(["AWS::SNS::Topic"]),
                    Tags={"sim2real": marker})
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=control), "NotFoundException"))
    listed = _members(rg, control, topic_arn, budget)
    assert listed == {topic_arn: "AWS::SNS::Topic"}, (
        f"the topic-only stack group lists types {sorted(listed.values())!r}"
    )

    want = (
        "BadRequestException",
        f"Query not valid: One or more resource types are not valid: {_RULE_TYPE}",
    )
    refused = ctx.unique_name("sim2real-xsvc-csnbadgrp-")
    # Registered first: should a create be accepted, its group is still deleted.
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=refused), "NotFoundException"))
    for types in ([_RULE_TYPE], ["AWS::SNS::Topic", _RULE_TYPE]):
        got = _refusal(lambda t=types: rg.create_group(
            Name=refused, ResourceQuery=stack_query(t), Tags={"sim2real": marker}
        ))
        assert got == want, f"CreateGroup with types {types!r} answered {got!r}"

    searched = _refusal(lambda: rg.search_resources(ResourceQuery=stack_query([_RULE_TYPE])))
    assert searched == want, f"SearchResources with the rule type answered {searched!r}"

    absent = _refusal(lambda: rg.get_group(Group=refused))
    assert absent == ("NotFoundException", "The specified group does not exist"), (
        f"reading the refused group answered {absent!r}"
    )

    tagged = ctx.unique_name("sim2real-xsvc-csntaggrp-")
    rg.create_group(
        Name=tagged,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps({
                "ResourceTypeFilters": [_RULE_TYPE],
                "TagFilters": [{"Key": "sim2real", "Values": [marker]}],
            }),
        },
        Tags={"sim2real": marker},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=tagged), "NotFoundException"))
    by_tag = _members(rg, tagged, rule_arn, budget)
    assert by_tag == {rule_arn: _RULE_TYPE}, (
        f"the rule-type tag group lists types {sorted(by_tag.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
