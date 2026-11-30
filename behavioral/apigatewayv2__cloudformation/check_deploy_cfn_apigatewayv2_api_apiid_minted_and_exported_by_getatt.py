"""deploy-cfn-apigatewayv2-api-apiid-minted-and-exported-by-getatt."""

from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-api-apiid-minted-and-exported-by-getatt"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

#: Only stops a stuck create from hanging the check.
_CREATE_CAP_S = 600.0
_WAIT_S = 3.0
_MARK = [{"Key": "sim2real", "Value": CHECK}]
#: API Gateway mints API ids as ten lowercase alphanumerics.
_MINTED = re.compile(r"[a-z0-9]{10}")


def _template(api_name: str) -> str:
    """One HTTP API whose stack exports its ApiId attribute beside its Ref."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Api": {
                    "Type": "AWS::ApiGatewayV2::Api",
                    "Properties": {
                        "Name": api_name,
                        "ProtocolType": "HTTP",
                        "DisableExecuteApiEndpoint": True,
                        "Tags": {"sim2real": CHECK},
                    },
                }
            },
            "Outputs": {
                "ByRef": {"Value": {"Ref": "Api"}},
                "ByAttribute": {"Value": {"Fn::GetAtt": ["Api", "ApiId"]}},
            },
        }
    )


def _settle(cfn, stack_id: str) -> str:
    """The stack status once it is no longer in progress."""
    end = time.monotonic() + _CREATE_CAP_S
    while True:
        st = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not st.endswith("_IN_PROGRESS"):
            return st
        if time.monotonic() > end:
            raise AssertionError(f"stack still {st!r} after {_CREATE_CAP_S}s")
        time.sleep(_WAIT_S)


def _apis_named(agw, name: str) -> list:
    hits, token = [], None
    while True:
        page = agw.get_apis(**({"NextToken": token} if token else {}))
        hits += [a["ApiId"] for a in page.get("Items", []) if a["Name"] == name]
        token = page.get("NextToken")
        if not token:
            return hits


def _delete(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ApiId is a read-only attribute the service mints: Fn::GetAtt exports it, equal to Ref
    and to the physical id, and GetApi resolves it to the stack's API until the stack is deleted.
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    stack = ctx.unique_name("sim2real-xsvc-getatt-")
    api_name = ctx.unique_name("sim2real-xsvc-ro-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(api_name), Tags=_MARK
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete(cfn, sid))
    st = _settle(cfn, stack_id)
    assert st == "CREATE_COMPLETE", f"the ApiId stack settled at {st!r}"

    outputs = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]
    }
    minted = outputs["ByAttribute"]
    assert minted == outputs["ByRef"], "Fn::GetAtt ApiId must equal the API's Ref"
    assert _MINTED.fullmatch(minted), f"ApiId has shape {len(minted)} chars, not 10 alphanumerics"
    api = agw.get_api(ApiId=minted)
    assert (api["ApiId"], api["Name"]) == (minted, api_name), (
        f"GetApi on the exported id names {api['Name']!r}, expected the stack's API"
    )
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Api")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == minted, (
        "the API's physical id must be the minted ApiId"
    )

    _delete(cfn, stack_id)
    gone = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert gone == "DELETE_COMPLETE", f"the ApiId stack delete settled at {gone!r}"
    assert _apis_named(agw, api_name) == [], "the stack delete must remove its API"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
