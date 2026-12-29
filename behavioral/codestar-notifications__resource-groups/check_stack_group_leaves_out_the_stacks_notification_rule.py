"""stack-group-leaves-out-the-stacks-notification-rule."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-group-leaves-out-the-stacks-notification-rule"
GROUP = "cross-service"
SERVICES = ["codestar-notifications", "resource-groups"]

_EVENTS = ["codedeploy-application-deployment-failed"]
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


def _body(app: str, topic: str, rule: str, marker: str) -> str:
    """A CodeDeploy application watched by a notification rule that publishes to an SNS topic."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "App": {
                "Type": "AWS::CodeDeploy::Application",
                "Properties": {"ApplicationName": app, "ComputePlatform": "Server"},
            },
            "Topic": {
                "Type": "AWS::SNS::Topic",
                "Properties": {"TopicName": topic, "Tags": [{"Key": "sim2real", "Value": marker}]},
            },
            "TopicPolicy": {
                "Type": "AWS::SNS::TopicPolicy",
                "Properties": {
                    "Topics": [{"Ref": "Topic"}],
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "codestar-notifications.amazonaws.com"},
                            "Action": "sns:Publish",
                            "Resource": {"Ref": "Topic"},
                        }],
                    },
                },
            },
            "Rule": {
                "Type": "AWS::CodeStarNotifications::NotificationRule",
                "DependsOn": "TopicPolicy",
                "Properties": {
                    "Name": rule,
                    "DetailType": "BASIC",
                    "EventTypeIds": _EVENTS,
                    "Resource": {"Fn::Sub": (
                        "arn:${AWS::Partition}:codedeploy:${AWS::Region}:${AWS::AccountId}"
                        ":application:${App}"
                    )},
                    "Targets": [{"TargetType": "SNS", "TargetAddress": {"Ref": "Topic"}}],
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


def _group_members(rg, group: str) -> dict:
    """ARN to resource type for every member ListGroupResources reports, across pages."""
    found = {}
    kwargs = {"Group": group}
    while True:
        page = rg.list_group_resources(**kwargs)
        assert page.get("QueryErrors", []) == [], f"group query errors: {page['QueryErrors']!r}"
        for item in page["Resources"]:
            found[item["Identifier"]["ResourceArn"]] = item["Identifier"]["ResourceType"]
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _members_once(rg, group: str, wanted: str, budget_s: float) -> dict:
    """Poll the group's members until ``wanted`` is one of them; raise when it never is."""
    deadline = time.monotonic() + budget_s
    while True:
        members = _group_members(rg, group)
        if wanted in members:
            return members
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s the group still lacks the expected member; "
                f"it lists types {sorted(members.values())!r}"
            )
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
            (e["LogicalResourceId"], e.get("ResourceStatus"))
            for e in cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
            if e["ResourceStatus"] == "CREATE_FAILED"
        ]
        if status != "ROLLBACK_COMPLETE" or [r for r, _ in failed] != ["Rule"]:
            break
    raise AssertionError(f"stack create ended at {status!r}; failed resources {failed!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack-based group lists a stack's SNS topic but not the stack's notification rule,
    while a tag-based group with the rule's tag does list that same rule.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    cfn = ctx.client("cloudformation")
    csn = ctx.client("codestar-notifications")
    rg = ctx.client("resource-groups")

    marker = ctx.unique_name("sim2real-xsvc-csnrg-")
    app = ctx.unique_name("sim2real-xsvc-csnapp-")
    topic = ctx.unique_name("sim2real-xsvc-csntopic-")
    rule = ctx.unique_name("sim2real-xsvc-csnrule-")

    stack_id = _deploy(ctx, cfn, _body(app, topic, rule, marker), marker)
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{ctx.region}:{ctx.account}"
        r":stack/sim2real-xsvc-csnstack-[^/]+/[0-9a-f-]{36}",
        stack_id,
    ), "the stack id is not a stack ARN in this account and Region"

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

    described = csn.describe_notification_rule(Arn=rule_arn)
    assert described["Name"] == rule, f"the stack's rule reads back named {described['Name']!r}"
    assert described["Resource"].endswith(f":application:{app}"), (
        f"the rule watches {described['Resource'].rsplit(':', 1)[-1]!r}, not the stack's application"
    )
    assert [t["TargetAddress"] for t in described["Targets"]] == [topic_arn], (
        f"the rule has {len(described['Targets'])} target(s), expected the stack's topic alone"
    )

    in_stack = {
        r["ResourceType"]
        for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack_id)
        for r in page["StackResourceSummaries"]
    }
    assert "AWS::CodeStarNotifications::NotificationRule" in in_stack, (
        f"the stack holds types {sorted(in_stack)!r}"
    )

    stack_group = ctx.unique_name("sim2real-xsvc-csnstackgrp-")
    rg.create_group(
        Name=stack_group,
        ResourceQuery={
            "Type": "CLOUDFORMATION_STACK_1_0",
            "Query": json.dumps(
                {"ResourceTypeFilters": ["AWS::AllSupported"], "StackIdentifier": stack_id}
            ),
        },
        Tags={"sim2real": marker},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=stack_group), "NotFoundException"))

    tag_group = ctx.unique_name("sim2real-xsvc-csntaggrp-")
    rg.create_group(
        Name=tag_group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps({
                "ResourceTypeFilters": ["AWS::AllSupported"],
                "TagFilters": [{"Key": "sim2real", "Values": [marker]}],
            }),
        },
        Tags={"sim2real": marker},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=tag_group), "NotFoundException"))

    left = ctx.time_left()
    budget = 180.0 if left is None else max(20.0, min(180.0, left - 120.0))

    # The tag-based group lists the rule first, so the rule is known to group queries before
    # the stack-based group is read for its absence.
    by_tag = _members_once(rg, tag_group, rule_arn, budget)
    assert by_tag.get(rule_arn) == "AWS::CodeStarNotifications::NotificationRule", (
        f"the tag-based group lists the rule as {by_tag.get(rule_arn)!r}"
    )

    by_stack = _members_once(rg, stack_group, topic_arn, budget)
    for read in range(3):
        if read:
            time.sleep(5)
            by_stack = _group_members(rg, stack_group)
        assert by_stack.get(topic_arn) == "AWS::SNS::Topic", (
            f"read {read + 1}: the stack's topic is listed as {by_stack.get(topic_arn)!r}"
        )
        assert rule_arn not in by_stack, (
            f"read {read + 1}: the stack-based group lists the stack's notification rule; "
            f"its member types are {sorted(by_stack.values())!r}"
        )
        assert "AWS::CodeStarNotifications::NotificationRule" not in by_stack.values(), (
            f"read {read + 1}: the stack-based group lists a notification rule among "
            f"{sorted(by_stack.values())!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
