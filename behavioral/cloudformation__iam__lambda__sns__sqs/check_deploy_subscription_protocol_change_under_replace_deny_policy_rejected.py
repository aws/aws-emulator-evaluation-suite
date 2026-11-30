"""deploy-subscription-protocol-change-under-replace-deny-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-subscription-protocol-change-under-replace-deny-policy-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam", "lambda", "sns", "sqs"]

_STACK_DEADLINE_S = 600.0
_HANDLER = "def handler(event, context):\n    return len(event.get('Records', []))\n"
_NO_REPLACE = json.dumps({"Statement": [
    {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
    {"Effect": "Deny", "Action": "Update:Replace", "Principal": "*",
     "Resource": "LogicalResourceId/Link"},
]})
_ALLOW_ALL = json.dumps({"Statement": [
    {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
]})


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


def _refusal(call) -> tuple:
    """(code, message) of the error ``call()`` raises; an unexpected success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _settled_rows(cf, stack_id: str, logical: str) -> list:
    """Every non-IN_PROGRESS status of one logical resource, oldest first."""
    events = [e for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
              for e in page["StackEvents"]]
    return [e["ResourceStatus"] for e in reversed(events)
            if e["LogicalResourceId"] == logical and not e["ResourceStatus"].endswith("_IN_PROGRESS")]


def _link_arn(cf, stack_id: str) -> str:
    return cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Link")[
        "StackResourceDetail"]["PhysicalResourceId"]


def _template(names: dict, *, to_function: bool, raw: bool) -> str:
    link = {"TopicArn": {"Ref": "Feed"}}
    if to_function:
        link.update(Protocol="lambda", Endpoint={"Fn::GetAtt": ["Worker", "Arn"]})
    else:
        link.update(Protocol="sqs", Endpoint={"Fn::GetAtt": ["Inbox", "Arn"]},
                    RawMessageDelivery=raw)
    return json.dumps({
        "Resources": {
            "Feed": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": names["topic"]}},
            "Inbox": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": names["queue"]}},
            "InboxAccess": {
                "Type": "AWS::SQS::QueuePolicy",
                "Properties": {
                    "Queues": [{"Ref": "Inbox"}],
                    "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                        "Action": "sqs:SendMessage",
                        "Resource": {"Fn::GetAtt": ["Inbox", "Arn"]},
                        "Condition": {"ArnEquals": {"aws:SourceArn": {"Ref": "Feed"}}},
                    }]},
                },
            },
            "WorkerRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }]},
                },
            },
            "Worker": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": names["function"], "Runtime": "python3.12",
                    "Handler": "index.handler", "Role": {"Fn::GetAtt": ["WorkerRole", "Arn"]},
                    "Code": {"ZipFile": _HANDLER},
                },
            },
            "WorkerInvoke": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Ref": "Worker"}, "Action": "lambda:InvokeFunction",
                    "Principal": "sns.amazonaws.com", "SourceArn": {"Ref": "Feed"},
                },
            },
            "Link": {
                "Type": "AWS::SNS::Subscription",
                "DependsOn": ["InboxAccess", "WorkerInvoke"],
                "Properties": link,
            },
        },
    })


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Changing an AWS::SNS::Subscription's Protocol is a replacement: a stack policy denying
    Update:Replace refuses it and keeps the subscription, allows an in-place edit, and an
    overriding policy lets the replacement create a new subscription and delete the old one.
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    lam = ctx.client("lambda")

    names = {"topic": ctx.unique_name("sim2real-xsvc-proto-"),
             "queue": ctx.unique_name("sim2real-xsvc-proto-q-"),
             "function": ctx.unique_name("sim2real-xsvc-proto-fn-")}
    stack = ctx.unique_name("sim2real-xsvc-proto-stack-")
    holder: dict = {}
    ctx.on_cleanup(lambda: _drop_stack(cf, holder))
    holder["id"] = stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template(names, to_function=False, raw=False),
        StackPolicyBody=_NO_REPLACE, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    status = _stack_status(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"create: expected CREATE_COMPLETE, got {status!r}"
    first_arn = _link_arn(cf, stack_id)
    attrs = sns.get_subscription_attributes(SubscriptionArn=first_arn)["Attributes"]
    assert (attrs["Protocol"], attrs["RawMessageDelivery"]) == ("sqs", "false"), (
        f"initial subscription: got protocol {attrs['Protocol']!r}, raw {attrs['RawMessageDelivery']!r}"
    )
    fn_arn = lam.get_function(FunctionName=names["function"])["Configuration"]["FunctionArn"]
    grant = json.loads(lam.get_policy(FunctionName=names["function"])["Policy"])["Statement"]
    principals = [s["Principal"] for s in grant]
    assert principals == [{"Service": "sns.amazonaws.com"}], (
        f"the function should grant SNS invoke only, got principals {principals!r}"
    )

    # Control: RawMessageDelivery is updated in place, which the policy allows.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, to_function=False, raw=True),
                    Capabilities=["CAPABILITY_IAM"])
    status = _stack_status(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place edit: expected UPDATE_COMPLETE, got {status!r}"
    assert _link_arn(cf, stack_id) == first_arn, "an in-place edit must keep the subscription ARN"
    raw = sns.get_subscription_attributes(SubscriptionArn=first_arn)["Attributes"]["RawMessageDelivery"]
    assert raw == "true", f"RawMessageDelivery after the in-place edit: expected 'true', got {raw!r}"

    # The plan classifies the Protocol change as a recreation.
    to_fn = _template(names, to_function=True, raw=True)
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName="protocol-plan",
                                 TemplateBody=to_fn, Capabilities=["CAPABILITY_IAM"])["Id"]
    end = time.monotonic() + 300
    while (plan := cf.describe_change_set(ChangeSetName=cs_id))["Status"] not in (
            "CREATE_COMPLETE", "FAILED"):
        assert time.monotonic() < end, f"change set still {plan['Status']!r} after 300s"
        time.sleep(3)
    assert plan["Status"] == "CREATE_COMPLETE", f"protocol plan ended {plan['Status']!r}"
    change = [c["ResourceChange"] for c in plan["Changes"]]
    summary = [(c["LogicalResourceId"], c["Action"], c["Replacement"]) for c in change]
    assert summary == [("Link", "Modify", "True")], f"protocol plan: got {summary!r}"
    rows = sorted((d["Target"]["Name"], d["Target"]["RequiresRecreation"])
                  for d in change[0]["Details"] if d["Target"]["Attribute"] == "Properties")
    assert ("Protocol", "Always") in rows, f"Protocol must require recreation, detail rows {rows!r}"
    cf.delete_change_set(ChangeSetName=cs_id)

    # The one break: the same Protocol change under the policy that denies Update:Replace.
    cf.update_stack(StackName=stack_id, TemplateBody=to_fn, Capabilities=["CAPABILITY_IAM"])
    status = _stack_status(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"denied replacement: expected UPDATE_ROLLBACK_COMPLETE, got {status!r}"
    )
    link_rows = _settled_rows(cf, stack_id, "Link")
    want_rows = ["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_COMPLETE"]
    assert link_rows == want_rows, f"subscription statuses: expected {want_rows!r}, got {link_rows!r}"
    assert _link_arn(cf, stack_id) == first_arn, "a refused replacement must keep the subscription"
    attrs = sns.get_subscription_attributes(SubscriptionArn=first_arn)["Attributes"]
    assert (attrs["Protocol"], attrs["Endpoint"].endswith(f":{names['queue']}")) == ("sqs", True), (
        f"after the refusal the subscription should still target the queue, got {attrs['Protocol']!r}"
    )

    # Restore: an overriding policy for this update lets the replacement run.
    cf.update_stack(StackName=stack_id, TemplateBody=to_fn, Capabilities=["CAPABILITY_IAM"],
                    StackPolicyDuringUpdateBody=_ALLOW_ALL)
    status = _stack_status(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"allowed replacement: expected UPDATE_COMPLETE, got {status!r}"
    second_arn = _link_arn(cf, stack_id)
    assert second_arn != first_arn, "a Protocol change must give the subscription a new ARN"
    attrs = sns.get_subscription_attributes(SubscriptionArn=second_arn)["Attributes"]
    assert (attrs["Protocol"], attrs["Endpoint"] == fn_arn) == ("lambda", True), (
        f"replacement subscription: got protocol {attrs['Protocol']!r}, endpoint is the "
        f"function: {attrs['Endpoint'] == fn_arn}"
    )
    gone = _refusal(lambda: sns.get_subscription_attributes(SubscriptionArn=first_arn))
    assert gone == ("NotFound", "Subscription does not exist"), (
        f"the replaced subscription must be deleted; GetSubscriptionAttributes answered {gone!r}"
    )

    _drop_stack(cf, holder)
    gone = _refusal(lambda: sns.get_subscription_attributes(SubscriptionArn=second_arn))
    assert gone == ("NotFound", "Subscription does not exist"), (
        f"stack delete must remove the subscription; GetSubscriptionAttributes answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
