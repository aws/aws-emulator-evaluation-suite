"""deploy-topic-inline-policy-tags-property-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-inline-policy-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

_STACK_DEADLINE_S = 600.0
_SID = "sim2real-account-subscribe"


def _stack_status(cf, stack_id: str, budget_s: float = _STACK_DEADLINE_S) -> str:
    """Poll the stack until it leaves every *_IN_PROGRESS status, then return that status."""
    end = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _drop_stack(cf, holder: dict) -> None:
    """Delete the stack this check created and wait for DELETE_COMPLETE; anything else raises."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    _stack_status(cf, stack_id)
    cf.delete_stack(StackName=stack_id)
    final = _stack_status(cf, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {final!r}")


def _launch(ctx, cf, name: str, body: str) -> str:
    """CreateStack with a sim2real tag; the delete is registered before the call returns an id."""
    holder: dict = {}
    ctx.on_cleanup(lambda: _drop_stack(cf, holder))
    holder["id"] = cf.create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": name}]
    )["StackId"]
    return holder["id"]


def _refusal(call) -> tuple:
    """(code, message) of the error ``call()`` raises; an unexpected success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _validation_findings(cf, stack_id: str) -> list:
    """(logical id, check name, status, failure mode, property path) of each validation error."""
    rows, token = [], None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cf.describe_events(**kw)
        rows += [
            (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
             e.get("ValidationFailureMode"), e.get("ValidationPath"))
            for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"
        ]
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _template(topic_name: str, tag_the_policy: bool) -> str:
    label = [{"Key": "sim2real-scope", "Value": "inline-policy"}]
    inline = {
        "TopicArn": {"Ref": "Feed"},
        "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": _SID, "Effect": "Allow",
                "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                "Action": "sns:Subscribe", "Resource": {"Ref": "Feed"},
            }],
        },
    }
    if tag_the_policy:
        inline["Tags"] = label
    return json.dumps({
        "Resources": {
            "Feed": {"Type": "AWS::SNS::Topic",
                     "Properties": {"TopicName": topic_name, "Tags": label}},
            "Inline": {"Type": "AWS::SNS::TopicInlinePolicy", "Properties": inline},
        }
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::SNS::TopicInlinePolicy takes no Tags: a template tagging it fails property validation
    and provisions nothing, while the same template tagging only the topic deploys both.
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")

    # Positive control: Tags on the topic, none on the inline policy.
    good_topic = ctx.unique_name("sim2real-xsvc-inltag-ok-")
    good_stack = ctx.unique_name("sim2real-xsvc-inltag-ok-stack-")
    good_id = _launch(ctx, cf, good_stack, _template(good_topic, False))
    status = _stack_status(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control create: expected CREATE_COMPLETE, got {status!r}"
    topic_arn = cf.describe_stack_resource(StackName=good_id, LogicalResourceId="Feed")[
        "StackResourceDetail"]["PhysicalResourceId"]
    topic_tags = {t["Key"]: t["Value"]
                  for t in sns.list_tags_for_resource(ResourceArn=topic_arn)["Tags"]}
    assert topic_tags.get("sim2real-scope") == "inline-policy", (
        f"the topic should carry its template tag, got keys {sorted(topic_tags)!r}"
    )
    policy = json.loads(sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"])
    granted = [(s.get("Sid"), s.get("Action")) for s in policy["Statement"]]
    assert granted == [(_SID, "sns:Subscribe")], (
        f"the inline policy should be the topic's only statement, got {granted!r}"
    )

    # The one change: the inline policy carries the same Tags.
    bad_topic = ctx.unique_name("sim2real-xsvc-inltag-bad-")
    bad_stack = ctx.unique_name("sim2real-xsvc-inltag-bad-stack-")
    bad_id = _launch(ctx, cf, bad_stack, _template(bad_topic, True))
    status = _stack_status(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"tagged inline policy: expected ROLLBACK_COMPLETE, got {status!r}"
    found = _validation_findings(cf, bad_id)
    want = [("Inline", "PROPERTY_VALIDATION", "FAILED", "FAIL", "/Resources/Inline/Properties/Tags")]
    assert found == want, f"validation errors: expected {want!r}, got {found!r}"
    left = cf.list_stack_resources(StackName=bad_id)["StackResourceSummaries"]
    assert left == [], f"a template refused in validation provisions nothing, got {left!r}"
    bad_arn = topic_arn.rsplit(":", 1)[0] + ":" + bad_topic
    gone = _refusal(lambda: sns.get_topic_attributes(TopicArn=bad_arn))
    assert gone == ("NotFound", "Topic does not exist"), (
        f"no topic may exist for the refused template; GetTopicAttributes answered {gone!r}"
    )

    _drop_stack(cf, {"id": good_id})
    gone = _refusal(lambda: sns.get_topic_attributes(TopicArn=topic_arn))
    assert gone == ("NotFound", "Topic does not exist"), (
        f"stack delete must delete the control topic; GetTopicAttributes answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
