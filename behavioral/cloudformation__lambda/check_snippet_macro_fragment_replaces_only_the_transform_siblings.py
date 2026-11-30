"""snippet-macro-fragment-replaces-only-the-transform-siblings."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "snippet-macro-fragment-replaces-only-the-transform-siblings"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_HANDLE = "AWS::CloudFormation::WaitConditionHandle"
_SLOT = "$$SLOT$$"

# Swaps the placeholder Type and records, in Metadata, which sibling keys it was handed.
_MACRO_SRC = (
    "def handler(event, context):\n"
    "    params = event.get('params') or {}\n"
    "    given = event['fragment']\n"
    "    out = dict(given)\n"
    "    if out.get('Type') == params.get('Slot'):\n"
    "        out['Type'] = params['Replacement']\n"
    "    out['Metadata'] = {'Siblings': sorted(given), 'Label': params.get('Label')}\n"
    "    return {'requestId': event['requestId'], 'status': 'success', 'fragment': out}\n"
)


def _macro_stack(fn_name: str, macro_name: str) -> str:
    role = {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                               "Action": "sts:AssumeRole"}],
            },
            "Tags": _TAGS,
        },
    }
    fn = {
        "Type": "AWS::Lambda::Function",
        "Properties": {
            "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["MacroRole", "Arn"]}, "Code": {"ZipFile": _MACRO_SRC},
            "MemorySize": 128, "Timeout": 10, "Tags": _TAGS,
        },
    }
    macro = {
        "Type": "AWS::CloudFormation::Macro",
        "Properties": {"Name": macro_name, "FunctionName": {"Fn::GetAtt": ["MacroFn", "Arn"]}},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"MacroRole": role, "MacroFn": fn, "MacroDef": macro},
    })


def _consumer(macro_name: str, label: str) -> dict:
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Swapped": {
                "Fn::Transform": {
                    "Name": macro_name,
                    "Parameters": {"Slot": _SLOT, "Replacement": _HANDLE, "Label": label},
                },
                "Type": _SLOT,
            },
            "Untouched": {"Type": _HANDLE},
        },
    }


def _deadline(ctx, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    return time.monotonic() + max(floor_s, (left if left is not None else 600.0) - 30.0)


def _stack_at_rest(ctx, cfn, stack_id: str) -> dict:
    """Poll the stack until no operation is in progress."""
    until = _deadline(ctx)
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > until:
            raise AssertionError(f"stack still {stack['StackStatus']!r} when the wait ran out")
        time.sleep(2)


def _change_set_done(ctx, cfn, cs_id: str) -> dict:
    """Poll the change set until it leaves its pending states."""
    until = _deadline(ctx)
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > until:
            raise AssertionError(f"change set still {cs['Status']!r} when the wait ran out")
        time.sleep(2)


def _drop(ctx, cfn, holder: dict) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    stack_id = holder.get("id")
    if not stack_id:
        return
    if cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    end = _stack_at_rest(ctx, cfn, stack_id)
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end['StackStatus']!r}")


def _body(raw) -> dict:
    return json.loads(raw) if isinstance(raw, str) else json.loads(json.dumps(raw))


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A snippet-level Fn::Transform hands the macro function only the call's siblings, and the
    fragment it returns takes the snippet's place in the processed template and the stack.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/macros-example.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-overview.html
    """
    cfn = ctx.client("cloudformation")
    macro_name = ctx.unique_name("sim2real-xsvc-snipmacro-").replace("-", "")
    label = ctx.unique_name("lbl-")
    macro_stack: dict = {}
    consumer_stack: dict = {}

    ctx.on_cleanup(lambda: _drop(ctx, cfn, macro_stack))
    macro_stack["id"] = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-snipreg-"),
        TemplateBody=_macro_stack(ctx.unique_name("sim2real-xsvc-snipfn-"), macro_name),
        Capabilities=["CAPABILITY_IAM"], Tags=_TAGS,
    )["StackId"]
    reg = _stack_at_rest(ctx, cfn, macro_stack["id"])
    assert reg["StackStatus"] == "CREATE_COMPLETE", f"macro stack ended {reg['StackStatus']!r}"

    consumer_name = ctx.unique_name("sim2real-xsvc-snipuse-")
    ctx.on_cleanup(lambda: _drop(ctx, cfn, consumer_stack))
    created = cfn.create_change_set(
        StackName=consumer_name, ChangeSetName=ctx.unique_name("sim2real-xsvc-snipcs-"),
        ChangeSetType="CREATE", TemplateBody=json.dumps(_consumer(macro_name, label)), Tags=_TAGS,
    )
    consumer_stack["id"] = created["StackId"]
    cs = _change_set_done(ctx, cfn, created["Id"])
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"change set ended {cs['Status']!r}: {cs.get('StatusReason')!r}"
    )

    processed = _body(cfn.get_template(
        StackName=consumer_stack["id"], ChangeSetName=created["Id"], TemplateStage="Processed",
    )["TemplateBody"])
    want_swapped = {"Type": _HANDLE, "Metadata": {"Siblings": ["Type"], "Label": label}}
    assert processed["Resources"]["Swapped"] == want_swapped, (
        f"processed Swapped is {processed['Resources']['Swapped']!r}, expected {want_swapped!r}"
    )
    assert processed["Resources"]["Untouched"] == {"Type": _HANDLE}, (
        f"the resource outside the transform became {processed['Resources']['Untouched']!r}"
    )
    assert "Fn::Transform" not in json.dumps(processed), (
        f"the processed template still holds the Fn::Transform call: {processed!r}"
    )
    original = _body(cfn.get_template(
        StackName=consumer_stack["id"], ChangeSetName=created["Id"], TemplateStage="Original",
    )["TemplateBody"])
    assert original == _consumer(macro_name, label), (
        f"the original template stage is not the submitted template: {original!r}"
    )

    planned = {
        c["ResourceChange"]["LogicalResourceId"]: (c["ResourceChange"]["Action"],
                                                   c["ResourceChange"]["ResourceType"])
        for c in cs["Changes"]
    }
    assert planned == {"Swapped": ("Add", _HANDLE), "Untouched": ("Add", _HANDLE)}, (
        f"the change set plans {planned!r}"
    )

    cfn.execute_change_set(ChangeSetName=created["Id"])
    live = _stack_at_rest(ctx, cfn, consumer_stack["id"])
    assert live["StackStatus"] == "CREATE_COMPLETE", f"consumer stack ended {live['StackStatus']!r}"
    detail = cfn.describe_stack_resource(StackName=consumer_stack["id"], LogicalResourceId="Swapped")[
        "StackResourceDetail"
    ]
    assert detail["ResourceType"] == _HANDLE, f"the deployed Swapped resource is {detail['ResourceType']!r}"
    assert detail["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the deployed Swapped resource is {detail['ResourceStatus']!r}"
    )
    meta = json.loads(detail["Metadata"])
    assert meta == want_swapped["Metadata"], f"the deployed resource carries Metadata {meta!r}"

    cfn.delete_stack(StackName=consumer_stack["id"])
    gone = _stack_at_rest(ctx, cfn, consumer_stack["id"])
    assert gone["StackStatus"] == "DELETE_COMPLETE", f"consumer stack delete ended {gone['StackStatus']!r}"
    cfn.delete_stack(StackName=macro_stack["id"])
    gone = _stack_at_rest(ctx, cfn, macro_stack["id"])
    assert gone["StackStatus"] == "DELETE_COMPLETE", f"macro stack delete ended {gone['StackStatus']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
