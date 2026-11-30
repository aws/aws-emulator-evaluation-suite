"""deploy-topic-policy-id-is-service-assigned-even-when-the-template-sets-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-policy-id-is-service-assigned-even-when-the-template-sets-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

_STACK_DEADLINE_S = 600.0
_SID = "sim2real-owner-publish"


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


def _template(topic_name: str, policy_id: str | None) -> str:
    props = {
        "Topics": [{"Ref": "Feed"}],
        "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": _SID, "Effect": "Allow",
                "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                "Action": "sns:Publish", "Resource": {"Ref": "Feed"},
            }],
        },
    }
    if policy_id is not None:
        props["Id"] = policy_id
    return json.dumps({
        "Resources": {
            "Feed": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}},
            "Access": {"Type": "AWS::SNS::TopicPolicy", "Properties": props},
        },
        "Outputs": {
            "PolicyId": {"Value": {"Fn::GetAtt": ["Access", "Id"]}},
            "PolicyRef": {"Value": {"Ref": "Access"}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AWS::SNS::TopicPolicy Id is set by the service and read through Fn::GetAtt and Ref; a template
    that sets Id itself still deploys, and the policy keeps a service-assigned Id instead.
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")

    # Positive control: the same template without Id deploys, and GetAtt Id names the policy.
    good_topic = ctx.unique_name("sim2real-xsvc-polid-ok-")
    good_stack = ctx.unique_name("sim2real-xsvc-polid-ok-stack-")
    good_id = _launch(ctx, cf, good_stack, _template(good_topic, None))
    status = _stack_status(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control create: expected CREATE_COMPLETE, got {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=good_id)["Stacks"][0]["Outputs"]}
    physical = cf.describe_stack_resource(StackName=good_id, LogicalResourceId="Access")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert outputs["PolicyId"], "Fn::GetAtt Access.Id resolved to an empty value"
    assert outputs["PolicyId"] == physical == outputs["PolicyRef"], (
        "GetAtt Id, Ref and the stack resource's physical id should be the same identifier; "
        f"equal pairs: getatt=ref {outputs['PolicyId'] == outputs['PolicyRef']}, "
        f"getatt=physical {outputs['PolicyId'] == physical}"
    )
    topic_arn = cf.describe_stack_resource(StackName=good_id, LogicalResourceId="Feed")[
        "StackResourceDetail"]["PhysicalResourceId"]
    policy = json.loads(sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"])
    sids = [s.get("Sid") for s in policy["Statement"]]
    assert sids == [_SID], f"the topic's policy should hold only the template statement, got {sids!r}"

    # The template now sets the read-only Id itself: the stack still deploys, under a service Id.
    chosen = "sim2real-chosen-id"
    set_topic = ctx.unique_name("sim2real-xsvc-polid-set-")
    set_stack = ctx.unique_name("sim2real-xsvc-polid-set-stack-")
    set_id = _launch(ctx, cf, set_stack, _template(set_topic, chosen))
    status = _stack_status(cf, set_id)
    assert status == "CREATE_COMPLETE", f"Id in template: expected CREATE_COMPLETE, got {status!r}"
    found = _validation_findings(cf, set_id)
    assert found == [], f"Id in template: expected no validation errors, got {found!r}"
    set_out = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=set_id)["Stacks"][0]["Outputs"]}
    set_physical = cf.describe_stack_resource(StackName=set_id, LogicalResourceId="Access")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert chosen not in (set_out["PolicyId"], set_physical), (
        f"the template's Id should not become the policy Id; GetAtt Id is {set_out['PolicyId']!r}"
    )
    assert set_out["PolicyId"] == set_physical == set_out["PolicyRef"], (
        "GetAtt Id, Ref and the physical id should agree when the template sets Id"
    )
    set_arn = cf.describe_stack_resource(StackName=set_id, LogicalResourceId="Feed")[
        "StackResourceDetail"]["PhysicalResourceId"]
    policy = json.loads(sns.get_topic_attributes(TopicArn=set_arn)["Attributes"]["Policy"])
    sids = [s.get("Sid") for s in policy["Statement"]]
    assert sids == [_SID], f"the policy should still be attached, got statement ids {sids!r}"
    assert policy.get("Id") != chosen, f"the topic's policy document Id became {policy.get('Id')!r}"

    _drop_stack(cf, {"id": set_id})
    gone = _refusal(lambda: sns.get_topic_attributes(TopicArn=set_arn))
    assert gone == ("NotFound", "Topic does not exist"), (
        f"stack delete must delete the second topic; GetTopicAttributes answered {gone!r}"
    )
    _drop_stack(cf, {"id": good_id})
    gone = _refusal(lambda: sns.get_topic_attributes(TopicArn=topic_arn))
    assert gone == ("NotFound", "Topic does not exist"), (
        f"stack delete must delete the control topic; GetTopicAttributes answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
