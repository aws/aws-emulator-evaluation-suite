"""deploy-cfn-gateway-response-released-type-delete-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-gateway-response-released-type-delete-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_STOPPED = (
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
)


def _stack_body(api_name: str, response_type: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Rest": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": api_name,
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Answer": {
                "Type": "AWS::ApiGateway::GatewayResponse",
                "Properties": {
                    "RestApiId": {"Ref": "Rest"},
                    "ResponseType": response_type,
                    "StatusCode": "418",
                },
            },
        },
    })


def _until_stopped(cfn, stack: str) -> str:
    limit = time.monotonic() + 600
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _STOPPED:
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"stack never left {status!r}")
        time.sleep(5)


def _tear_down_stack(cfn, stack: str) -> None:
    """DeleteStack and poll until DescribeStacks stops finding it."""
    cfn.delete_stack(StackName=stack)
    limit = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError":
                raise
            return
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > limit:
            raise AssertionError(f"stack delete reached {status!r}")
        time.sleep(5)


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call raises AssertionError."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {accepted!r}")


def _state(apigw, api_id: str, response_type: str) -> tuple:
    r = apigw.get_gateway_response(restApiId=api_id, responseType=response_type)
    return r["defaultResponse"], r.get("statusCode")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a stack's ResponseType change releases a gateway response type, deleting that type
    is refused as not found, while a customized type in the same API still deletes.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-gwrel-")
    api_name = ctx.unique_name("sim2real-xsvc-gwrel-api-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_stack_body(api_name, "QUOTA_EXCEEDED"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _tear_down_stack(cfn, stack))
    status = _until_stopped(cfn, stack)
    assert status == "CREATE_COMPLETE", f"create stopped at {status!r}"
    api_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Rest")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert _state(apigw, api_id, "QUOTA_EXCEEDED") == (False, "418"), (
        f"QUOTA_EXCEEDED after create: {_state(apigw, api_id, 'QUOTA_EXCEEDED')!r}"
    )

    cfn.update_stack(StackName=stack, TemplateBody=_stack_body(api_name, "THROTTLED"))
    status = _until_stopped(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"update stopped at {status!r}"
    assert _state(apigw, api_id, "QUOTA_EXCEEDED")[0] is True, (
        "QUOTA_EXCEEDED is still customized after the replacement"
    )

    # Twin control: a type customized directly in the same API deletes cleanly.
    apigw.put_gateway_response(restApiId=api_id, responseType="BAD_REQUEST_BODY", statusCode="422")
    assert _state(apigw, api_id, "BAD_REQUEST_BODY") == (False, "422"), (
        f"BAD_REQUEST_BODY after put: {_state(apigw, api_id, 'BAD_REQUEST_BODY')!r}"
    )
    apigw.delete_gateway_response(restApiId=api_id, responseType="BAD_REQUEST_BODY")
    assert _state(apigw, api_id, "BAD_REQUEST_BODY")[0] is True, (
        "BAD_REQUEST_BODY is still customized after its delete"
    )

    got = _refused(
        lambda: apigw.delete_gateway_response(restApiId=api_id, responseType="QUOTA_EXCEEDED")
    )
    assert got == ("NotFoundException", "Gateway response type not defined on api"), (
        f"deleting the released type returned {got!r}"
    )
    assert _state(apigw, api_id, "THROTTLED") == (False, "418"), (
        f"the stack's THROTTLED response changed: {_state(apigw, api_id, 'THROTTLED')!r}"
    )
    assert _state(apigw, api_id, "QUOTA_EXCEEDED")[0] is True, (
        "QUOTA_EXCEEDED changed after the refused delete"
    )

    _tear_down_stack(cfn, stack)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
