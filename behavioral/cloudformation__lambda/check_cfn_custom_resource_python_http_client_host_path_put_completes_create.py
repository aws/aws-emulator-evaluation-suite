"""cfn-custom-resource-python-http-client-host-path-put-completes-create."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-custom-resource-python-http-client-host-path-put-completes-create"
GROUP = "custom-resources"
SERVICES = ["cloudformation", "lambda"]

#: A stack transition takes seconds to minutes; the cap only stops a hung poll.
_STACK_CAP_S = 600.0
_POLL_S = 2.0
_TAGS = [{"Key": "sim2real", "Value": CHECK}]

# An HTTPSConnection to the ResponseURL's host, then a PUT of its path and query.
_HANDLER = r"""
import http.client
import json
from urllib.parse import urlsplit


def handler(event, context):
    props = event['ResourceProperties']
    body = json.dumps({
        'Status': 'SUCCESS',
        'PhysicalResourceId': props['PhysicalId'],
        'StackId': event['StackId'],
        'RequestId': event['RequestId'],
        'LogicalResourceId': event['LogicalResourceId'],
        'Data': {'Echo': props['Value'], 'RequestType': event['RequestType']},
    }).encode()
    u = urlsplit(event['ResponseURL'])
    conn = http.client.HTTPSConnection(u.hostname, timeout=20)
    conn.request('PUT', u.path + '?' + u.query, body=body,
                 headers={'content-type': '', 'content-length': str(len(body))})
    status = conn.getresponse().status
    if status != 200:
        raise RuntimeError(f'response PUT answered {status}')
"""


def _template(value: str, physical_id: str) -> dict:
    return {
        "Resources": {
            "Role": _role(),
            "Fn": _function("python3.13", _HANDLER),
            "Echo": {
                "Type": "Custom::Echo",
                "Properties": {
                    "ServiceToken": {"Fn::GetAtt": ["Fn", "Arn"]},
                    "ServiceTimeout": "30",
                    "PhysicalId": physical_id,
                    "Value": value,
                },
            },
        },
        "Outputs": {
            "Echo": {"Value": {"Fn::GetAtt": ["Echo", "Echo"]}},
            "RequestType": {"Value": {"Fn::GetAtt": ["Echo", "RequestType"]}},
            "PhysicalId": {"Value": {"Ref": "Echo"}},
        },
    }


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Python custom resource that PUTs its response over http.client to the ResponseURL's host
    and path completes the create, and its Data is readable by Fn::GetAtt.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/crpg-ref-responses.html
    """
    cfn = ctx.client("cloudformation")
    value = ctx.unique_name("echo-")
    physical_id = ctx.unique_name("sim2real-cr-")
    stack_id = _create(ctx, cfn, ctx.unique_name("sim2real-crpyhc-"), _template(value, physical_id))

    stack = _settle(ctx, cfn, stack_id)
    _expect(cfn, stack, "CREATE_COMPLETE")
    outputs = _outputs(stack)
    want = {"Echo": value, "RequestType": "Create", "PhysicalId": physical_id}
    assert outputs == want, f"stack outputs were {outputs!r}, expected {want!r}"
    rows = _rows(cfn, stack_id, "Echo")
    assert rows[-1][0] == "CREATE_COMPLETE" and rows[-1][2] == physical_id, (
        f"the custom resource must complete as the physical id it responded with, "
        f"{physical_id!r}; its events were {rows!r}"
    )


def _role(service: str = "lambda.amazonaws.com", policies: list | None = None) -> dict:
    """An execution role trusted by *service*, with only the inline *policies* given."""
    props: dict = {
        "AssumeRolePolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        },
        "Tags": _TAGS,
    }
    if policies:
        props["Policies"] = policies
    return {"Type": "AWS::IAM::Role", "Properties": props}


def _function(runtime: str, code: str, role: str = "Role") -> dict:
    """An inline-code function; its role grants no log writes, so no log group outlives the stack."""
    return {
        "Type": "AWS::Lambda::Function",
        "Properties": {
            "Runtime": runtime,
            "Handler": "index.handler",
            "Timeout": 30,
            "Role": {"Fn::GetAtt": [role, "Arn"]},
            "Code": {"ZipFile": code},
            "Tags": _TAGS,
        },
    }


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s.

    A teardown passes ``ctx=None`` and waits the full cap_s.
    """
    left = None if ctx is None else ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = None if ctx is None else ctx.time_left()
    return left is not None and left <= 6.0


def _settle(ctx, cfn, stack_id: str) -> dict:
    """Poll DescribeStacks by StackId until the stack leaves every *_IN_PROGRESS status."""
    timeout = _budget_s(ctx, _STACK_CAP_S)
    deadline = time.monotonic() + timeout
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {stack_id} was {stack['StackStatus']}")
            raise AssertionError(
                f"stack {stack_id} still {stack['StackStatus']!r} after {timeout:.0f}s"
            )
        time.sleep(_POLL_S)


def _events(cfn, stack_id: str) -> list[dict]:
    """Every stack event, oldest first."""
    events: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        events.extend(page["StackEvents"])
    return list(reversed(events))


def _expect(cfn, stack: dict, want: str) -> None:
    """The settled stack is in status *want*; otherwise name every failed resource event."""
    if stack["StackStatus"] == want:
        return
    failed = [
        (e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
        for e in _events(cfn, stack["StackId"])
        if e["ResourceStatus"].endswith("_FAILED")
    ]
    raise AssertionError(
        f"stack ended {stack['StackStatus']!r} ({stack.get('StackStatusReason')!r}), expected "
        f"{want!r}; failed events: {failed!r}"
    )


def _rows(cfn, stack_id: str, logical_id: str) -> list[tuple]:
    """(status, reason, physical id) of every event of *logical_id*, oldest first."""
    return [
        (e["ResourceStatus"], e.get("ResourceStatusReason"), e.get("PhysicalResourceId"))
        for e in _events(cfn, stack_id)
        if e["LogicalResourceId"] == logical_id
    ]


def _outputs(stack: dict) -> dict[str, str]:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _create(ctx, cfn, name: str, template: dict) -> str:
    """CreateStack with rollback on; the teardown is registered before the first wait."""
    stack_id = cfn.create_stack(
        StackName=name,
        TemplateBody=json.dumps(template),
        Capabilities=["CAPABILITY_IAM"],
        Tags=_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _teardown_stack(cfn, sid))
    return stack_id


def _teardown_stack(cfn, stack_id: str) -> None:
    """Delete the stack by StackId and wait for DELETE_COMPLETE; raises on any other end.

    A custom resource whose handler refuses its Delete is retained on a second delete, since
    nothing outside the stack backs it.
    """
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    if stack["StackStatus"].endswith("_IN_PROGRESS"):
        stack = _settle(None, cfn, stack_id)
    if stack["StackStatus"] != "DELETE_FAILED":
        cfn.delete_stack(StackName=stack_id)
        stack = _settle(None, cfn, stack_id)
    if stack["StackStatus"] == "DELETE_FAILED":
        refused = [
            r["LogicalResourceId"]
            for r in cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
            if r["ResourceStatus"] == "DELETE_FAILED" and r["ResourceType"].startswith("Custom::")
        ]
        cfn.delete_stack(StackName=stack_id, RetainResources=refused)
        stack = _settle(None, cfn, stack_id)
    _expect(cfn, stack, "DELETE_COMPLETE")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
