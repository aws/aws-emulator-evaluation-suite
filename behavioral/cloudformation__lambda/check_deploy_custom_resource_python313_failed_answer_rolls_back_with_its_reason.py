"""deploy-custom-resource-python313-failed-answer-rolls-back-with-its-reason."""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-custom-resource-python313-failed-answer-rolls-back-with-its-reason"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# Bounds the wait for an answer that never comes, so a lost response fails the resource instead
# of holding the stack for the default hour.
_SERVICE_TIMEOUT_S = 180
_STACK_WAIT_S = 600.0

_HANDLER = r'''
import hashlib
import json
import urllib.request


def _reply(event, status, physical_id, reason=None):
    doc = {
        "Status": status,
        "PhysicalResourceId": physical_id,
        "StackId": event["StackId"],
        "RequestId": event["RequestId"],
        "LogicalResourceId": event["LogicalResourceId"],
        "Data": {},
    }
    if reason is not None:
        doc["Reason"] = reason
    body = json.dumps(doc).encode("utf-8")
    req = urllib.request.Request(
        event["ResponseURL"], data=body, method="PUT", headers={"Content-Type": ""}
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        resp.read()


def handler(event, context):
    props = event["ResourceProperties"]
    own_id = "sim2real-cr-" + hashlib.sha256(props["Seed"].encode("utf-8")).hexdigest()[:20]
    kind = event["RequestType"]
    if kind == "Create" and props["Verdict"] == "refuse":
        _reply(event, "FAILED", own_id, reason=props["Refusal"])
    elif kind == "Create":
        _reply(event, "SUCCESS", own_id)
    elif kind == "Delete" and event.get("PhysicalResourceId") == own_id:
        _reply(event, "SUCCESS", own_id)
    elif kind == "Delete":
        _reply(event, "FAILED", own_id, reason="Delete named " + repr(event.get("PhysicalResourceId")))
    else:
        _reply(event, "FAILED", own_id, reason="unhandled " + kind)
'''


def _template(fn_name: str) -> str:
    def custom(seed_param: str, verdict: str, **extra) -> dict[str, Any]:
        return {
            "Type": "AWS::CloudFormation::CustomResource",
            "Properties": {
                "ServiceToken": {"Fn::GetAtt": ["Responder", "Arn"]},
                "ServiceTimeout": _SERVICE_TIMEOUT_S,
                "Seed": {"Ref": seed_param},
                "Verdict": verdict,
                **extra,
            },
        }

    refused = custom("RefusedSeed", "refuse", Refusal={"Ref": "Refusal"})
    # The refused resource waits for the control, so the control is created, then rolled back.
    refused["DependsOn"] = "Control"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "ControlSeed": {"Type": "String"},
            "RefusedSeed": {"Type": "String"},
            "Refusal": {"Type": "String"},
        },
        "Resources": {
            "ResponderRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                },
            },
            "Responder": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Timeout": 45,
                    "Role": {"Fn::GetAtt": ["ResponderRole", "Arn"]},
                    "Code": {"ZipFile": _HANDLER},
                },
            },
            "Control": custom("ControlSeed", "accept"),
            "Refused": refused,
        },
    })


def _settle(read, done, *, budget_s: float, what: str):
    """Poll ``read`` until ``done``; 2 s between the first reads, growing to 10 s."""
    deadline = time.monotonic() + budget_s
    gap = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still {seen!r} after {budget_s}s")
        time.sleep(gap)
        gap = min(gap * 1.5, 10.0)


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _history(cfn, stack_id: str) -> list[dict[str, Any]]:
    """The stack's events in the order they happened."""
    out: list[dict[str, Any]] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out.extend(page["StackEvents"])
    out.reverse()
    return out


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; returning normally is a failure."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack, retaining a custom resource that cannot be deleted; raise if not gone."""
    if _stack_status(cfn, stack_id) == "DELETE_COMPLETE":
        return
    terminal = {"DELETE_COMPLETE", "DELETE_FAILED"}
    cfn.delete_stack(StackName=stack_id)
    end = _settle(lambda: _stack_status(cfn, stack_id), lambda s: s in terminal,
                  budget_s=_STACK_WAIT_S, what=f"stack {stack_id} delete")
    if end == "DELETE_FAILED":
        keep = [r["LogicalResourceId"] for r in
                cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
                if r["ResourceStatus"] == "DELETE_FAILED"]
        cfn.delete_stack(StackName=stack_id, RetainResources=keep)
        end = _settle(lambda: _stack_status(cfn, stack_id), lambda s: s in terminal,
                      budget_s=_STACK_WAIT_S, what=f"stack {stack_id} retaining delete")
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} could not be deleted: {end!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A python3.13 custom resource answering FAILED rolls the stack back to ROLLBACK_COMPLETE with
    its Reason in the events, while a SUCCESS twin in the same stack is created and rolled back.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-crf313-")
    control_seed = ctx.unique_name("ctl-")
    refused_seed = ctx.unique_name("ref-")
    refusal = ctx.unique_name("sim2real-refused-by-handler-")

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-crf313-"),
        TemplateBody=_template(fn_name),
        Parameters=[
            {"ParameterKey": "ControlSeed", "ParameterValue": control_seed},
            {"ParameterKey": "RefusedSeed", "ParameterValue": refused_seed},
            {"ParameterKey": "Refusal", "ParameterValue": refusal},
        ],
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))

    final = _settle(lambda: _stack_status(cfn, stack_id),
                    lambda s: not s.endswith("_IN_PROGRESS"),
                    budget_s=_STACK_WAIT_S, what="stack create")
    events = _history(cfn, stack_id)
    trail = [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
             for e in events]
    assert final == "ROLLBACK_COMPLETE", (
        f"a FAILED answer to Create must end in ROLLBACK_COMPLETE, the stack ended {final!r}; "
        f"events: {trail!r}"
    )

    def steps(logical_id: str) -> list[str]:
        return [e["ResourceStatus"] for e in events if e["LogicalResourceId"] == logical_id]

    # The SUCCESS twin proves the function and its answers work; only the FAILED status differs.
    control = steps("Control")
    assert "CREATE_COMPLETE" in control and control[-1:] == ["DELETE_COMPLETE"], (
        f"Control should be created, then deleted by the rollback; its events are {control!r}"
    )
    refused_steps = steps("Refused")
    assert "CREATE_FAILED" in refused_steps and refused_steps[-1:] == ["DELETE_COMPLETE"], (
        f"Refused should fail its create, then be deleted by the rollback; its events are "
        f"{refused_steps!r}; stack events: {trail!r}"
    )
    broken = [(lid, st) for lid, st, _ in trail if st in {"DELETE_FAILED", "UPDATE_FAILED"}]
    assert broken == [], f"the rollback hit failures: {broken!r}"

    failed = [e for e in events
              if e["LogicalResourceId"] == "Refused" and e["ResourceStatus"] == "CREATE_FAILED"]
    reason = failed[0].get("ResourceStatusReason") or ""
    expected = re.compile(
        r"Received response status \[FAILED\] from custom resource\. Message returned: "
        + re.escape(refusal)
        + r" \(RequestId: [0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\)"
    )
    assert expected.fullmatch(reason), (
        f"Refused CREATE_FAILED reason is {reason!r}; expected the handler's Reason {refusal!r} "
        f"in CloudFormation's FAILED-response wording"
    )

    code, message = _refusal(lambda: lam.get_function(FunctionName=fn_name))
    want_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    assert code == "ResourceNotFoundException", (
        f"after the rollback, GetFunction gave {code!r}: {message!r}"
    )
    assert message == f"Function not found: {want_arn}", (
        f"after the rollback, the GetFunction message is {message!r}"
    )
    resources = cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    left = sorted((r["LogicalResourceId"], r["ResourceStatus"]) for r in resources
                  if r["ResourceStatus"] != "DELETE_COMPLETE")
    assert left == [], f"resources not deleted by the rollback: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
