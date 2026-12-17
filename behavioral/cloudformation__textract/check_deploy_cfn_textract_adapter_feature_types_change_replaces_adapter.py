"""deploy-cfn-textract-adapter-feature-types-change-replaces-adapter."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-textract-adapter-feature-types-change-replaces-adapter"
GROUP = "deploy"
SERVICES = ["cloudformation", "textract"]

_STACK_WAIT_S = 600.0
_STACK_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_CHANGE_SET_DONE = {"CREATE_COMPLETE", "FAILED", "DELETE_COMPLETE", "DELETE_FAILED"}


def _adapter_template(name: str, features: list[str]) -> str:
    """A stack holding one Textract adapter, exporting its ARN and id."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "QueryAdapter": {
                "Type": "AWS::Textract::Adapter",
                "Properties": {
                    "AdapterName": name,
                    "FeatureTypes": features,
                    "AutoUpdate": "DISABLED",
                    "Description": "sim2real adapter replaced on a FeatureTypes change",
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            }
        },
        "Outputs": {
            "Arn": {"Value": {"Fn::GetAtt": ["QueryAdapter", "Arn"]}},
            "Id": {"Value": {"Fn::GetAtt": ["QueryAdapter", "AdapterId"]}},
        },
    })


def _stack_settled(cf, stack_id: str, budget_s: float) -> dict:
    """DescribeStacks for ``stack_id`` once its status is terminal."""
    stop_at = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _STACK_DONE:
            return stack
        if time.monotonic() > stop_at:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _change_set_settled(cf, change_set_id: str, budget_s: float) -> dict:
    """DescribeChangeSet for ``change_set_id`` once it is no longer being computed."""
    stop_at = time.monotonic() + budget_s
    while True:
        described = cf.describe_change_set(ChangeSetName=change_set_id)
        if described["Status"] in _CHANGE_SET_DONE:
            return described
        if time.monotonic() > stop_at:
            raise AssertionError(f"change set still {described['Status']!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    try:
        cf.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return  # the stack id no longer resolves: nothing left to delete
        raise
    final = _stack_settled(cf, stack_id, _STACK_WAIT_S)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final['StackStatus']!r}")


def _failures(cf, stack_id: str) -> list[tuple[str, str, str]]:
    """``(logical id, status, reason)`` of every FAILED stack event, newest first."""
    pages = cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [
        (e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason", ""))
        for page in pages for e in page["StackEvents"] if e["ResourceStatus"].endswith("FAILED")
    ]


def _outputs(stack: dict) -> dict:
    return {row["OutputKey"]: row["OutputValue"] for row in stack.get("Outputs", [])}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _ids_named(tx, name: str) -> list[str]:
    pages = tx.get_paginator("list_adapters").paginate()
    return sorted(
        item["AdapterId"] for page in pages for item in page["Adapters"]
        if item["AdapterName"] == name
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """FeatureTypes on AWS::Textract::Adapter is create-only: a change set that changes it plans a
    replacement, and executing it leaves a new adapter while the original id is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-textract-adapter.html
    """
    cf = ctx.client("cloudformation")
    tx = ctx.client("textract")
    adapter_name = ctx.unique_name("sim2real-xsvc-replace-")
    # Adapter names are unique, so the replacement is created under a new one.
    renamed = ctx.unique_name("sim2real-xsvc-replaced-")
    stack_name = ctx.unique_name("sim2real-xsvc-adapter-replace-")

    stack_id = cf.create_stack(
        StackName=stack_name,
        TemplateBody=_adapter_template(adapter_name, ["QUERIES"]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    created = _stack_settled(cf, stack_id, _STACK_WAIT_S)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"initial stack ended {created['StackStatus']!r}"
    )
    first = _outputs(created)
    first_id = first["Id"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{12,1011}", first_id), f"AdapterId shape: {first_id!r}"
    assert first["Arn"].endswith(f":textract:{ctx.region}:{ctx.account}:/adapters/{first_id}"), (
        f"GetAtt Arn {first['Arn']!r} does not name adapter {first_id!r} in this account"
    )
    original = tx.get_adapter(AdapterId=first_id)
    assert (original["AdapterName"], original["FeatureTypes"]) == (adapter_name, ["QUERIES"]), (
        f"GetAdapter on the deployed adapter reads {original!r}"
    )

    change_set_id = cf.create_change_set(
        StackName=stack_id,
        ChangeSetName=ctx.unique_name("sim2real-xsvc-features-"),
        ChangeSetType="UPDATE",
        TemplateBody=_adapter_template(renamed, ["QUERIES", "QUERIES"]),
    )["Id"]
    plan = _change_set_settled(cf, change_set_id, 300.0)
    assert plan["Status"] == "CREATE_COMPLETE", (
        f"change set ended {plan['Status']!r}: {plan.get('StatusReason')!r}"
    )
    planned = [
        (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
         c["ResourceChange"].get("Replacement"))
        for c in plan["Changes"]
    ]
    assert planned == [("QueryAdapter", "Modify", "True")], f"planned changes: {planned!r}"
    because = sorted(
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in plan["Changes"][0]["ResourceChange"]["Details"]
        if d["Target"].get("Attribute") == "Properties"
    )
    assert because == [("AdapterName", "Never"), ("FeatureTypes", "Always")], (
        f"property changes planned: {because!r}"
    )

    cf.execute_change_set(ChangeSetName=change_set_id)
    updated = _stack_settled(cf, stack_id, _STACK_WAIT_S)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"executing the change set ended {updated['StackStatus']!r}; failed resource events: "
        f"{_failures(cf, stack_id)!r}"
    )
    second = _outputs(updated)
    second_id = second["Id"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{12,1011}", second_id), f"AdapterId shape: {second_id!r}"
    assert second_id != first_id, f"the adapter kept its id {second_id!r} across a replacement"
    assert second["Arn"].endswith(f":textract:{ctx.region}:{ctx.account}:/adapters/{second_id}"), (
        f"GetAtt Arn {second['Arn']!r} does not name the replacement adapter {second_id!r}"
    )
    replacement = tx.get_adapter(AdapterId=second_id)
    assert (replacement["AdapterName"], replacement["FeatureTypes"]) == (
        renamed, ["QUERIES", "QUERIES"]
    ), (
        f"the replacement adapter reads name {replacement['AdapterName']!r} and feature types "
        f"{replacement['FeatureTypes']!r}"
    )

    gone = _refusal(lambda: tx.get_adapter(AdapterId=first_id))
    assert gone == ("ResourceNotFoundException", "Adapter Id not found."), (
        f"GetAdapter on the replaced adapter answered {gone!r}"
    )
    dead = _refusal(lambda: tx.update_adapter(AdapterId=first_id, Description="after replacement"))
    assert dead == ("ResourceNotFoundException", "Adapter Id not found."), (
        f"UpdateAdapter on the replaced adapter answered {dead!r}"
    )
    listed = (_ids_named(tx, adapter_name), _ids_named(tx, renamed))
    assert listed == ([], [second_id]), (
        f"ListAdapters holds {len(listed[0])} adapter(s) under the original name and "
        f"{len(listed[1])} under the new one, expected 0 and only the replacement"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
