"""cfn-custom-resource-unanswered-create-fails-at-service-timeout."""
from __future__ import annotations

import json
import time
import uuid

from behavioral_harness import tags

CHECK = "cfn-custom-resource-unanswered-create-fails-at-service-timeout"
GROUP = "custom-resources"
SERVICES = ["cloudformation", "lambda"]

#: A stack transition takes seconds to minutes; the cap only stops a hung poll.
_STACK_CAP_S = 600.0
_POLL_S = 2.0
_TAGS = [{"Key": "sim2real", "Value": CHECK}]

# Answers each request to the ResponseURL's hostname and path; the properties say how to answer.
_HANDLER = r"""
const https = require('https');
exports.handler = async (event) => {
  const props = event.ResourceProperties;
  const old = event.OldResourceProperties || {};
  if ((props.SilentOn || '').split(',').includes(event.RequestType)) {
    return;
  }
  let failed = (props.FailOn || '').split(',').includes(event.RequestType);
  let reason = props.Reason;
  if (event.RequestType === 'Delete' && props.StrictDelete === 'true'
      && event.PhysicalResourceId !== props.PhysicalId) {
    failed = true;
    reason = 'Delete named ' + event.PhysicalResourceId;
  }
  const body = JSON.stringify({
    Status: failed ? 'FAILED' : 'SUCCESS',
    Reason: failed ? reason : undefined,
    PhysicalResourceId: event.RequestType === 'Delete' ? event.PhysicalResourceId : props.PhysicalId,
    StackId: event.StackId,
    RequestId: event.RequestId,
    LogicalResourceId: event.LogicalResourceId,
    NoEcho: props.NoEcho === 'true',
    Data: {
      Echo: props.Value,
      RequestType: event.RequestType,
      OldValue: old.Value || '',
      Pad: event.RequestType === 'Create' ? 'x'.repeat(Number(props.Pad || '0')) : '',
    },
  });
  const u = new URL(event.ResponseURL);
  await new Promise((resolve, reject) => {
    const req = https.request({
      hostname: u.hostname,
      path: u.pathname + u.search,
      method: 'PUT',
      headers: { 'content-type': '', 'content-length': Buffer.byteLength(body) },
    }, (res) => { res.resume(); res.on('end', resolve); });
    req.on('error', reject);
    req.end(body);
  });
};
"""

_PARAMS = ("Value", "PhysicalId", "FailOn", "SilentOn", "Reason", "Pad", "NoEcho", "StrictDelete")


def _template(outputs: tuple[str, ...] = ("Echo", "RequestType", "OldValue")) -> dict:
    """Role, function and one Custom::Probe whose properties are the stack's parameters."""
    params = {p: {"Type": "String", "Default": ""} for p in _PARAMS}
    probe_props = {p: {"Ref": p} for p in _PARAMS}
    probe_props["ServiceToken"] = {"Fn::GetAtt": ["Fn", "Arn"]}
    probe_props["ServiceTimeout"] = "30"
    out = {k: {"Value": {"Fn::GetAtt": ["Probe", k]}} for k in outputs}
    out["PhysicalId"] = {"Value": {"Ref": "Probe"}}
    return {
        "Parameters": params,
        "Resources": {
            "Role": _role(),
            "Fn": _function("nodejs22.x", _HANDLER),
            "Probe": {"Type": "Custom::Probe", "Properties": probe_props},
        },
        "Outputs": out,
    }


def _params(**values: str) -> list[dict]:
    return [{"ParameterKey": k, "ParameterValue": values.get(k, "")} for k in _PARAMS]


def _create_with(ctx, cfn, name: str, template: dict, **values: str) -> str:
    """CreateStack with the probe's parameters; the teardown is registered before the first wait."""
    stack_id = cfn.create_stack(
        StackName=name,
        TemplateBody=json.dumps(template),
        Parameters=_params(**values),
        Capabilities=["CAPABILITY_IAM"],
        Tags=_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _teardown_stack(cfn, sid))
    return stack_id


def _update_with(cfn, stack_id: str, **values: str) -> None:
    cfn.update_stack(
        StackName=stack_id,
        UsePreviousTemplate=True,
        Parameters=_params(**values),
        Capabilities=["CAPABILITY_IAM"],
        Tags=_TAGS,
    )


def _failed_reason(reason: str, rows: list[tuple], status: str) -> str:
    """The *status* event's reason: CloudFormation's wrapper around the handler's Reason."""
    got = [r for s, r, _ in rows if s == status]
    assert len(got) == 1, f"expected one {status} event, the probe's events were {rows!r}"
    text = got[0] or ""
    prefix = f"Received response status [FAILED] from custom resource. Message returned: {reason} "
    request_id = text[len(prefix) + len("(RequestId: "):-1]
    assert text == f"{prefix}(RequestId: {request_id})" and _is_uuid(request_id), (
        f"the {status} reason must be the handler's Reason {reason!r} in CloudFormation's "
        f"wrapper, got {text!r}"
    )
    return text


def _is_uuid(text: str) -> bool:
    try:
        return str(uuid.UUID(text)) == text
    except ValueError:
        return False


_NO_RESPONSE = (
    "CloudFormation did not receive a response from your Custom Resource. Please check your logs "
    "for requestId [{request_id}]. If you are using the Python cfn-response module, you may need "
    "to update your Lambda function code so that CloudFormation can attach the updated version."
)


# timing:real-time — lease: 30 s https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-cloudformation-customresource.html
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A custom resource whose handler never answers Create fails once its ServiceTimeout passes,
    and the stack rolls back with the rollback's Delete answered.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-cloudformation-customresource.html
    """
    cfn = ctx.client("cloudformation")
    physical_id = ctx.unique_name("sim2real-cr-")
    stack_id = _create_with(ctx, cfn, ctx.unique_name("sim2real-crsilent-"), _template(),
                            Value="v1", PhysicalId=physical_id, SilentOn="Create")

    stack = _settle(ctx, cfn, stack_id)
    _expect(cfn, stack, "ROLLBACK_COMPLETE")
    rows = _rows(cfn, stack_id, "Probe")
    failed = [r or "" for s, r, _ in rows if s == "CREATE_FAILED"]
    assert len(failed) == 1, f"expected one CREATE_FAILED, the probe's events were {rows!r}"
    request_id = failed[0].partition("requestId [")[2].partition("]")[0]
    want = _NO_RESPONSE.format(request_id=request_id)
    assert failed[0] == want and _is_uuid(request_id), (
        f"the CREATE_FAILED reason was {failed[0]!r}, expected {want!r}"
    )
    assert rows[-1][0] == "DELETE_COMPLETE", (
        f"the rollback must delete the unanswered probe, its events were {rows!r}"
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
