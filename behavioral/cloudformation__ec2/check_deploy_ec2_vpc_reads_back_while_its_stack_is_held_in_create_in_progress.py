"""deploy-ec2-vpc-reads-back-while-its-stack-is-held-in-create-in-progress."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-vpc-reads-back-while-its-stack-is-held-in-create-in-progress"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0



def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]

def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks until the stack reaches a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)

def delete_stack(cf, stack_id):
    """Delete the stack and raise unless it reaches DELETE_COMPLETE within one deadline."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")

def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` until ``done(result)`` and return the result; fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)

def delete_stack_named(cf, name, stack_id=None):
    """Delete the stack by ``stack_id``, else by ``name``; a name never accepted is a no-op."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)

def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged with its own name, its delete registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]

def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}

def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]

def _expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``; ``undo`` an unexpected success."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


_CIDR = "10.86.0.0/16"
_VPC_ID = re.compile(r"vpc-[0-9a-f]{8,17}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _CIDR}},
            "Gate": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
            "Hold": {"Type": "AWS::CloudFormation::WaitCondition", "DependsOn": "Net",
                     "Properties": {"Handle": {"Ref": "Gate"}, "Timeout": "900", "Count": 1}},
        },
        "Outputs": {"NetRef": {"Value": {"Ref": "Net"}},
                    "Signals": {"Value": {"Fn::GetAtt": ["Hold", "Data"]}}},
    })


def _resource(cf, stack_id, logical_id):
    """``(status, physical id)`` of a stack resource, ``(None, None)`` before it has started."""
    rows = [r for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]
            if r["LogicalResourceId"] == logical_id]
    return (rows[0]["ResourceStatus"], rows[0].get("PhysicalResourceId")) if rows else (None, None)


def _signal(ctx, url, body):
    """PUT one wait-condition signal to the handle's published URL; return the HTTP status."""
    req = urllib.request.Request(ctx.endpoint_url(url), data=json.dumps(body).encode(),
                                 method="PUT", headers={"Content-Type": ""})
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        return resp.status


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:data-plane", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """While an unsignalled wait condition holds it, a new stack stays CREATE_IN_PROGRESS with its
    VPC already created and readable in EC2; the signal completes it and the VPC goes with delete.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/view-stack-events.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-xsvc-held-")

    stack_id = create_stack(ctx, cf, stack, _template())
    # The VPC completes first; the wait condition then holds the stack until it is signalled.
    net = until(lambda: _resource(cf, stack_id, "Net"), lambda r: r[0] == "CREATE_COMPLETE",
                timeout_s=300.0)
    vpc_id = net[1]
    assert _VPC_ID.fullmatch(vpc_id or ""), f"VPC physical id is not a VPC id: {vpc_id!r}"
    hold = until(lambda: _resource(cf, stack_id, "Hold"), lambda r: r[0] == "CREATE_IN_PROGRESS")
    assert hold[0] == "CREATE_IN_PROGRESS", f"wait condition reads {hold!r}"
    held = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert held["StackStatus"] == "CREATE_IN_PROGRESS", (
        f"a stack whose wait condition is unsignalled reads {held['StackStatus']!r}")
    assert "Outputs" not in held, f"outputs before the create completed: {held['Outputs']!r}"
    vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
    assert (vpc["CidrBlock"], vpc["State"]) == (_CIDR, "available"), (
        f"VPC of the held stack reads {(vpc['CidrBlock'], vpc['State'])!r}")
    tagged = {t["Key"]: t["Value"] for t in vpc.get("Tags", [])}
    assert tagged.get("aws:cloudformation:stack-id") == stack_id, f"VPC tags {tagged!r}"

    url = _resource(cf, stack_id, "Gate")[1]
    handle_host = f"cloudformation-waitcondition-{ctx.region}"
    wrong = ctx.published_url_mismatch(url or "", labels=(handle_host,))
    assert not wrong, f"wait condition handle is not a presigned handle URL: {wrong}"
    status = _signal(ctx, url, {"Status": "SUCCESS", "UniqueId": "net", "Data": vpc_id,
                                "Reason": "network ready"})
    assert status == 200, f"signal PUT answered HTTP {status}"
    status = wait_stack(cf, stack_id, timeout_s=300.0)
    assert status == "CREATE_COMPLETE", f"signalled stack ended {status!r}"
    out = stack_outputs(cf, stack_id)
    assert out["NetRef"] == vpc_id, f"Ref {out['NetRef']!r} != physical id {vpc_id!r}"
    assert json.loads(out["Signals"]) == {"net": vpc_id}, f"wait condition Data {out['Signals']!r}"

    delete_stack(cf, stack_id)
    refused = ("InvalidVpcID.NotFound", f"The vpc ID '{vpc_id}' does not exist")
    _expect_error(lambda: ec2.describe_vpcs(VpcIds=[vpc_id]), *refused)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
