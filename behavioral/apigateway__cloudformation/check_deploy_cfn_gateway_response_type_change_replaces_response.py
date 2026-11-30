"""deploy-cfn-gateway-response-type-change-replaces-response."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-gateway-response-type-change-replaces-response"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_MEDIA = "application/json"
_PAYLOAD = '{"reason":"sim2real custom gateway answer"}'
_FINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _doc(api_name: str, response_type: str, status_code: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Gateway": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": api_name,
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Custom": {
                "Type": "AWS::ApiGateway::GatewayResponse",
                "Properties": {
                    "RestApiId": {"Ref": "Gateway"},
                    "ResponseType": response_type,
                    "StatusCode": status_code,
                    "ResponseTemplates": {_MEDIA: _PAYLOAD},
                },
            },
        },
    })


def _wait_final(cfn, stack: str) -> str:
    stop = time.monotonic() + 600
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _FINAL:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack status still {status!r} at the deadline")
        time.sleep(5)


def _phys(cfn, stack: str, logical: str) -> str:
    res = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=logical)
    return res["StackResourceDetail"]["PhysicalResourceId"]


def _delete_stack(cfn, stack: str) -> None:
    """Delete and poll to gone; DELETE_FAILED or the deadline raises."""
    cfn.delete_stack(StackName=stack)
    stop = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > stop:
            raise AssertionError(f"stack delete ended at {status!r}")
        time.sleep(5)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a stack GatewayResponse's ResponseType replaces it: the new type carries the
    customization and the old type falls back to its default response.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-gwresp-")
    api_name = ctx.unique_name("sim2real-xsvc-gwresp-api-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_doc(api_name, "UNAUTHORIZED", "401"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    status = _wait_final(cfn, stack)
    assert status == "CREATE_COMPLETE", f"create settled at {status!r}"

    api_id = _phys(cfn, stack, "Gateway")
    before_id = _phys(cfn, stack, "Custom")
    unauth = apigw.get_gateway_response(restApiId=api_id, responseType="UNAUTHORIZED")
    observed = (unauth["defaultResponse"], unauth["statusCode"], unauth["responseTemplates"])
    assert observed == (False, "401", {_MEDIA: _PAYLOAD}), (
        f"UNAUTHORIZED after create was {observed!r}"
    )
    denied = apigw.get_gateway_response(restApiId=api_id, responseType="ACCESS_DENIED")
    assert denied["defaultResponse"] is True, (
        f"ACCESS_DENIED was already customized: {denied['defaultResponse']!r}"
    )

    cfn.update_stack(StackName=stack, TemplateBody=_doc(api_name, "ACCESS_DENIED", "403"))
    status = _wait_final(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"update settled at {status!r}"

    after_id = _phys(cfn, stack, "Custom")
    assert after_id != before_id, "the ResponseType change kept the gateway response id"
    assert _phys(cfn, stack, "Gateway") == api_id, "the RestApi was replaced too"

    denied = apigw.get_gateway_response(restApiId=api_id, responseType="ACCESS_DENIED")
    observed = (denied["defaultResponse"], denied["statusCode"], denied["responseTemplates"])
    assert observed == (False, "403", {_MEDIA: _PAYLOAD}), (
        f"ACCESS_DENIED after the update was {observed!r}"
    )
    unauth = apigw.get_gateway_response(restApiId=api_id, responseType="UNAUTHORIZED")
    assert unauth["defaultResponse"] is True, (
        f"UNAUTHORIZED kept a customization after the replacement: {unauth!r}"
    )
    assert unauth.get("responseTemplates", {}).get(_MEDIA) != _PAYLOAD, (
        "UNAUTHORIZED still serves the stack's template"
    )
    custom = {
        r["responseType"]
        for r in apigw.get_gateway_responses(restApiId=api_id, limit=500)["items"]
        if not r["defaultResponse"]
    }
    assert custom == {"ACCESS_DENIED"}, f"customized types after the update: {sorted(custom)!r}"

    _delete_stack(cfn, stack)
    pages = apigw.get_paginator("get_rest_apis").paginate()
    still = {a["id"] for page in pages for a in page.get("items", [])}
    assert api_id not in still, "the stack delete left its RestApi listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
