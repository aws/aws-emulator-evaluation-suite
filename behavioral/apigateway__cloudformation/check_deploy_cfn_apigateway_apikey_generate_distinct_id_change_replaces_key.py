"""deploy-cfn-apigateway-apikey-generate-distinct-id-change-replaces-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigateway-apikey-generate-distinct-id-change-replaces-key"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_KEY = "DistinctKey"


def _body(description: str, distinct: bool) -> str:
    # No Name: a custom name would block the replacement, which needs a second key of that name.
    resource = {
        "Type": "AWS::ApiGateway::ApiKey",
        "Properties": {
            "Description": description,
            "GenerateDistinctId": distinct,
            "Enabled": False,
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {_KEY: resource}})


def _terminal(cfn, stack: str) -> str:
    """Poll the stack until its status is no longer an *_IN_PROGRESS one."""
    deadline = time.monotonic() + 360
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(4)
    raise AssertionError(f"stack {stack} did not settle; last status {status!r}")


def _remove(cfn, stack: str) -> None:
    """Delete the stack, waiting for it to disappear; DELETE_FAILED raises."""
    cfn.delete_stack(StackName=stack)
    for _ in range(90):
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack} reached DELETE_FAILED")
        time.sleep(4)
    raise AssertionError(f"stack {stack} still present after the delete budget")


def _physical(cfn, stack: str) -> str:
    detail = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=_KEY)
    return detail["StackResourceDetail"]["PhysicalResourceId"]


def _ids_described(apigw, description: str) -> set:
    pages = apigw.get_paginator("get_api_keys").paginate()
    return {k["id"] for page in pages for k in page["items"] if k.get("description") == description}


def _error(fn) -> tuple[str, str]:
    """(code, message) of what ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a successful response {out!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GenerateDistinctId is create-only on AWS::ApiGateway::ApiKey: flipping it plans and performs
    a replacement, leaving one key with the unchanged description under a new id, the old id gone.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-distinct-")
    description = ctx.unique_name("sim2real-xsvc-dk-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_body(description, True),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove(cfn, stack))
    status = _terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"initial deploy ended {status!r}"
    before = _physical(cfn, stack)
    assert _ids_described(apigw, description) == {before}, (
        "the deployed key is not the one key GetApiKeys lists with its description"
    )

    cfn.create_change_set(
        StackName=stack,
        ChangeSetName="flip-distinct",
        TemplateBody=_body(description, False),
        ChangeSetType="UPDATE",
    )
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        plan = cfn.describe_change_set(StackName=stack, ChangeSetName="flip-distinct")
        if plan["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        time.sleep(2)
    assert plan["Status"] == "CREATE_COMPLETE", (
        f"change set ended {plan['Status']!r}: {plan.get('StatusReason')!r}"
    )
    planned = [c["ResourceChange"] for c in plan["Changes"]]
    summary = [(c["LogicalResourceId"], c["Action"], c["Replacement"]) for c in planned]
    assert summary == [(_KEY, "Modify", "True")], f"change set planned {summary!r}"
    details = {
        d["Target"]["Name"]: d["Target"]["RequiresRecreation"]
        for d in planned[0]["Details"]
        if d["Target"]["Attribute"] == "Properties"
    }
    assert details == {"GenerateDistinctId": "Always"}, f"property details were {details!r}"

    cfn.execute_change_set(StackName=stack, ChangeSetName="flip-distinct")
    status = _terminal(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"executing the change set left the stack {status!r}"

    after = _physical(cfn, stack)
    assert after != before, "the stack kept the original key id after a create-only change"
    fresh = apigw.get_api_key(apiKey=after)
    assert (fresh["description"], fresh["enabled"]) == (description, False), (
        f"replacement key reads description={fresh['description']!r} enabled={fresh['enabled']!r}"
    )
    listed = _ids_described(apigw, description)
    assert listed == {after}, (
        f"GetApiKeys lists {len(listed)} key(s) with the description, expected only the replacement"
    )
    got = _error(lambda: apigw.get_api_key(apiKey=before))
    assert got == ("NotFoundException", "Invalid API Key identifier specified"), (
        f"reading the original key id after replacement gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
