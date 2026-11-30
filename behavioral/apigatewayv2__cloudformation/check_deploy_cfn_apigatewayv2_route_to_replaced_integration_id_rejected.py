"""deploy-cfn-apigatewayv2-route-to-replaced-integration-id-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-route-to-replaced-integration-id-rejected"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

#: Keeps a wedged stack operation from hanging the check; not a latency claim.
_MAX_WAIT_S = 600.0
_NAP_S = 3.0
_TAG_LIST = [{"Key": "sim2real", "Value": CHECK}]
_ROUTE_KEY = "ping"


def _spec(base: str, home: str) -> str:
    """WebSocket APIs ``Origin`` and ``Destination`` and one MOCK integration on ``home``."""
    apis = {
        logical: {
            "Type": "AWS::ApiGatewayV2::Api",
            "Properties": {
                "Name": f"{base}-{logical.lower()}",
                "ProtocolType": "WEBSOCKET",
                "RouteSelectionExpression": "$request.body.op",
                "Tags": {"sim2real": CHECK},
            },
        }
        for logical in ("Origin", "Destination")
    }
    apis["Backend"] = {
        "Type": "AWS::ApiGatewayV2::Integration",
        "Properties": {"ApiId": {"Ref": home}, "IntegrationType": "MOCK"},
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": apis})


def _await_stable(cfn, stack_id: str) -> str:
    """Status of the stack after its current operation stops being in progress."""
    cutoff = time.monotonic() + _MAX_WAIT_S
    while True:
        s = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not s.endswith("_IN_PROGRESS"):
            return s
        if time.monotonic() > cutoff:
            raise AssertionError(f"stack held {s!r} beyond {_MAX_WAIT_S}s")
        time.sleep(_NAP_S)


def _physical_of(cfn, stack_id: str, logical: str) -> str:
    got = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return got["StackResourceDetail"]["PhysicalResourceId"]


def _refused(fn) -> tuple:
    """(code, message) of the refusal; success is itself an assertion failure."""
    try:
        ok = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {ok!r}")


def _route_keys(agw, api_id: str) -> list:
    keys, token = [], None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys += [(r["RouteKey"], r.get("Target")) for r in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return sorted(keys)


def _drop_route(agw, api_id: str, route_id: str) -> None:
    try:
        agw.delete_route(ApiId=api_id, RouteId=route_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _tear_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After an ApiId change replaces a MOCK integration, a route on the new API that targets
    the old integration id is refused and not created, while the replacement's id is accepted.
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    base = ctx.unique_name("sim2real-xsvc-rt-")
    stack = ctx.unique_name("sim2real-xsvc-rtstk-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_spec(base, "Origin"), Tags=_TAG_LIST
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _tear_stack(cfn, sid))
    s = _await_stable(cfn, stack_id)
    assert s == "CREATE_COMPLETE", f"the stack create stopped at {s!r}"
    stale = _physical_of(cfn, stack_id, "Backend")
    destination = _physical_of(cfn, stack_id, "Destination")

    cfn.update_stack(StackName=stack_id, TemplateBody=_spec(base, "Destination"))
    s = _await_stable(cfn, stack_id)
    assert s == "UPDATE_COMPLETE", f"the ApiId update stopped at {s!r}"
    current = _physical_of(cfn, stack_id, "Backend")
    assert current != stale, "the ApiId change must give the integration a new id"

    code, msg = _refused(
        lambda: agw.create_route(
            ApiId=destination, RouteKey=_ROUTE_KEY, Target=f"integrations/{stale}"
        )
    )
    want = (
        "BadRequestException",
        f"Unable to find route target of type integrations with ID {stale}",
    )
    assert (code, msg) == want, (
        f"a route to the replaced integration answered {code!r}: {msg!r}"
    )
    assert _route_keys(agw, destination) == [], (
        f"the refused route left routes {_route_keys(agw, destination)!r}"
    )

    made = agw.create_route(
        ApiId=destination, RouteKey=_ROUTE_KEY, Target=f"integrations/{current}"
    )
    ctx.on_cleanup(lambda rid=made["RouteId"]: _drop_route(agw, destination, rid))
    assert made["Target"] == f"integrations/{current}", "the control route names its target"
    listed = _route_keys(agw, destination)
    assert listed == [(_ROUTE_KEY, f"integrations/{current}")], (
        f"the destination API lists {len(listed)} route(s), expected only the control route"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
