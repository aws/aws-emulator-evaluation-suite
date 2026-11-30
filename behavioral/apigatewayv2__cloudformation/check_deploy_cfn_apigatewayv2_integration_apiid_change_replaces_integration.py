"""deploy-cfn-apigatewayv2-integration-apiid-change-replaces-integration."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-integration-apiid-change-replaces-integration"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

#: Bounds a hung stack operation; a healthy one settles well inside it.
_SETTLE_CAP_S = 600.0
_PAUSE_S = 3.0
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_GONE = ("Invalid Integration identifier specified", "NotFoundException")


def _body(api_name: str, owner: str, note: str) -> str:
    """Two WebSocket APIs and one MOCK integration attached to the API named by ``owner``."""

    def ws(suffix: str) -> dict:
        return {
            "Type": "AWS::ApiGatewayV2::Api",
            "Properties": {
                "Name": f"{api_name}-{suffix}",
                "ProtocolType": "WEBSOCKET",
                "RouteSelectionExpression": "$request.body.action",
                "Tags": {"sim2real": CHECK},
            },
        }

    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "FirstApi": ws("one"),
                "SecondApi": ws("two"),
                "MockTarget": {
                    "Type": "AWS::ApiGatewayV2::Integration",
                    "Properties": {
                        "ApiId": {"Ref": owner},
                        "IntegrationType": "MOCK",
                        "Description": note,
                    },
                },
            },
        }
    )


def _settled(cfn, stack_id: str) -> str:
    """The stack's status once no operation is in progress on it."""
    deadline = time.monotonic() + _SETTLE_CAP_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_SETTLE_CAP_S}s")
        time.sleep(_PAUSE_S)


def _physical(cfn, stack_id: str) -> dict:
    rows = cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    return {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in rows}


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but answered {got!r}")


def _integration_ids(agw, api_id: str) -> list:
    ids, token = [], None
    while True:
        kw = {"ApiId": api_id, **({"NextToken": token} if token else {})}
        page = agw.get_integrations(**kw)
        ids += [i["IntegrationId"] for i in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return ids


def _api_ids(agw) -> list:
    ids, token = [], None
    while True:
        page = agw.get_apis(**({"NextToken": token} if token else {}))
        ids += [a["ApiId"] for a in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return ids


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Integration's Description changes in place, but pointing its create-only ApiId at
    another API creates a new integration there and deletes the one on the first API.
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    stack = ctx.unique_name("sim2real-xsvc-intg-")
    api_name = ctx.unique_name("sim2real-xsvc-ws-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_body(api_name, "FirstApi", "alpha"), Tags=_LABEL
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    status = _settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create settled at {status!r}, expected CREATE_COMPLETE"

    ids = _physical(cfn, stack_id)
    first, second, original = ids["FirstApi"], ids["SecondApi"], ids["MockTarget"]
    got = agw.get_integration(ApiId=first, IntegrationId=original)
    assert (got["IntegrationType"], got.get("Description")) == ("MOCK", "alpha"), (
        f"the deployed integration reads back {got['IntegrationType']!r}/{got.get('Description')!r}"
    )

    # Control: a mutable property changes without a new physical resource.
    cfn.update_stack(StackName=stack_id, TemplateBody=_body(api_name, "FirstApi", "beta"))
    status = _settled(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update settled at {status!r}"
    kept = _physical(cfn, stack_id)["MockTarget"]
    assert kept == original, "a Description change must keep the integration's physical id"
    desc = agw.get_integration(ApiId=first, IntegrationId=original).get("Description")
    assert desc == "beta", f"the in-place update left Description {desc!r}, expected 'beta'"

    cfn.update_stack(StackName=stack_id, TemplateBody=_body(api_name, "SecondApi", "beta"))
    status = _settled(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"ApiId update settled at {status!r}"
    after = _physical(cfn, stack_id)
    moved = after["MockTarget"]
    assert moved != original, "an ApiId change must give the integration a new physical id"
    assert (after["FirstApi"], after["SecondApi"]) == (first, second), (
        "re-pointing the integration must leave both APIs in place"
    )

    fresh = agw.get_integration(ApiId=second, IntegrationId=moved)
    assert (fresh["IntegrationType"], fresh.get("Description")) == ("MOCK", "beta"), (
        f"the replacement reads back {fresh['IntegrationType']!r}/{fresh.get('Description')!r}"
    )
    assert _integration_ids(agw, second) == [moved], "the second API holds only the replacement"
    assert _integration_ids(agw, first) == [], "the first API must keep no integration"
    code, msg = _refusal(lambda: agw.get_integration(ApiId=first, IntegrationId=original))
    assert (msg, code) == _GONE, f"reading the replaced integration answered {code!r}: {msg!r}"

    _drop_stack(cfn, stack_id)
    final = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"the stack delete settled at {final!r}"
    left = {first, second} & set(_api_ids(agw))
    assert not left, f"{len(left)} of the stack's APIs survived the stack delete"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
