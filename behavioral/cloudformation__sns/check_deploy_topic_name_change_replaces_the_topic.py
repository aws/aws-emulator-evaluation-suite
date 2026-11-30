"""deploy-topic-name-change-replaces-the-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-name-change-replaces-the-topic"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

_STACK_DEADLINE_S = 600.0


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


def _prepared_change(cf, stack_id: str, body: str, label: str) -> dict:
    """Create an UPDATE change set, poll it to a terminal status, and return the one resource change."""
    cs_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=label, TemplateBody=body, ChangeSetType="UPDATE"
    )["Id"]
    end = time.monotonic() + 300
    while True:
        desc = cf.describe_change_set(ChangeSetName=cs_id)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > end:
            raise AssertionError(f"change set {label} still {desc['Status']!r} after 300s")
        time.sleep(3)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {label}: expected CREATE_COMPLETE, got {desc['Status']!r}"
    )
    changes = desc["Changes"]
    assert len(changes) == 1, f"change set {label}: expected one change, got {len(changes)}"
    return {"id": cs_id, "change": changes[0]["ResourceChange"]}


def _property_rows(change: dict) -> list:
    """(property name, RequiresRecreation) for each property-level detail of a resource change."""
    return sorted(
        (d["Target"]["Name"], d["Target"]["RequiresRecreation"])
        for d in change["Details"]
        if d["Target"]["Attribute"] == "Properties"
    )


def _physical_id(cf, stack_id: str, logical: str) -> str:
    return cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]


def _refusal(call) -> tuple:
    """(code, message) of the error ``call()`` raises; an unexpected success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _template(topic_name: str, display: str) -> str:
    return json.dumps({
        "Resources": {
            "Feed": {
                "Type": "AWS::SNS::Topic",
                "Properties": {"TopicName": topic_name, "DisplayName": display},
            }
        }
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::SNS::Topic DisplayName edit updates the topic in place, while a TopicName edit is a
    replacement: a new topic under the new name, and the old topic deleted.
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")

    first_name = ctx.unique_name("sim2real-xsvc-rename-a-")
    second_name = ctx.unique_name("sim2real-xsvc-rename-b-")
    stack = ctx.unique_name("sim2real-xsvc-rename-stack-")
    stack_id = _launch(ctx, cf, stack, _template(first_name, "before"))
    status = _stack_status(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"create: expected CREATE_COMPLETE, got {status!r}"
    first_arn = _physical_id(cf, stack_id, "Feed")
    assert first_arn.endswith(f":{ctx.account}:{first_name}"), (
        f"topic physical id should end with the account and {first_name!r}, got {first_arn!r}"
    )
    shown = sns.get_topic_attributes(TopicArn=first_arn)["Attributes"]["DisplayName"]
    assert shown == "before", f"DisplayName after create: expected 'before', got {shown!r}"

    # Control: DisplayName is mutable, so the plan modifies the topic without recreating it.
    edit = _prepared_change(cf, stack_id, _template(first_name, "after"), "display-edit")
    change = edit["change"]
    plan = (change["Action"], change["LogicalResourceId"], change["Replacement"])
    assert plan == ("Modify", "Feed", "False"), f"DisplayName plan: expected Modify/False, got {plan!r}"
    rows = _property_rows(change)
    assert rows == [("DisplayName", "Never")], f"DisplayName detail rows: got {rows!r}"
    cf.execute_change_set(ChangeSetName=edit["id"])
    status = _stack_status(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"DisplayName update: expected UPDATE_COMPLETE, got {status!r}"
    kept = _physical_id(cf, stack_id, "Feed")
    assert kept == first_arn, "an in-place DisplayName update must keep the same topic ARN"
    shown = sns.get_topic_attributes(TopicArn=first_arn)["Attributes"]["DisplayName"]
    assert shown == "after", f"DisplayName after update: expected 'after', got {shown!r}"

    # TopicName is create-only: the plan replaces the topic.
    rename = _prepared_change(cf, stack_id, _template(second_name, "after"), "name-edit")
    change = rename["change"]
    plan = (change["Action"], change["LogicalResourceId"], change["Replacement"])
    assert plan == ("Modify", "Feed", "True"), f"TopicName plan: expected Modify/True, got {plan!r}"
    rows = _property_rows(change)
    assert rows == [("TopicName", "Always")], f"TopicName detail rows: got {rows!r}"
    cf.execute_change_set(ChangeSetName=rename["id"])
    status = _stack_status(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"TopicName update: expected UPDATE_COMPLETE, got {status!r}"

    second_arn = _physical_id(cf, stack_id, "Feed")
    assert second_arn != first_arn, "a TopicName change must give the resource a new topic ARN"
    assert second_arn.endswith(f":{ctx.account}:{second_name}"), (
        f"replacement topic should be named {second_name!r}, got an ARN ending "
        f"{second_arn.rsplit(':', 1)[-1]!r}"
    )
    shown = sns.get_topic_attributes(TopicArn=second_arn)["Attributes"]["DisplayName"]
    assert shown == "after", f"replacement DisplayName: expected 'after', got {shown!r}"
    gone = _refusal(lambda: sns.get_topic_attributes(TopicArn=first_arn))
    assert gone == ("NotFound", "Topic does not exist"), (
        f"the replaced topic must be deleted; GetTopicAttributes answered {gone!r}"
    )
    names = [t["TopicArn"] for page in sns.get_paginator("list_topics").paginate()
             for t in page["Topics"]]
    assert second_arn in names and first_arn not in names, (
        "ListTopics should hold the replacement topic and not the replaced one"
    )

    _drop_stack(cf, {"id": stack_id})
    gone = _refusal(lambda: sns.get_topic_attributes(TopicArn=second_arn))
    assert gone == ("NotFound", "Topic does not exist"), (
        f"stack delete must delete the replacement topic; GetTopicAttributes answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
