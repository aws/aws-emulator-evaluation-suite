"""deploy-restapi-inline-body-update-adds-path-in-place."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-restapi-inline-body-update-adds-path-in-place"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]


def _mock_get(status_text: str) -> dict:
    return {
        "security": [{"sigv4": []}],
        "responses": {"200": {"description": "ok"}},
        "x-amazon-apigateway-integration": {
            "type": "mock",
            "requestTemplates": {"application/json": '{"statusCode": 200}'},
            "responses": {"default": {
                "statusCode": "200",
                "responseTemplates": {"application/json": json.dumps({"s": status_text})}}},
        },
    }


def _template(api_name: str, paths: list[str]) -> str:
    body = {
        "openapi": "3.0.1",
        "info": {"title": api_name, "version": "1.0"},
        "paths": {p: {"get": _mock_get(p.strip("/"))} for p in paths},
        "components": {"securitySchemes": {"sigv4": {
            "type": "apiKey", "name": "Authorization", "in": "header",
            "x-amazon-apigateway-authtype": "awsSigv4"}}},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {"Type": "AWS::ApiGateway::RestApi", "Properties": {
                "Body": body, "EndpointConfiguration": {"Types": ["REGIONAL"]}}},
            "Snapshot": {"Type": "AWS::ApiGateway::Deployment",
                         "Properties": {"RestApiId": {"Ref": "Api"}, "Description": "first"}},
        },
        "Outputs": {"ApiId": {"Value": {"Ref": "Api"}},
                    "RootId": {"Value": {"Fn::GetAtt": ["Api", "RootResourceId"]}}},
    })


def _time(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 90.0)


def _final_status(cf, stack_id: str, budget_s: float) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS status (never ends on a review state)."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete(cf, stack_id: str, budget_s: float) -> None:
    status = _final_status(cf, stack_id, budget_s)
    if status == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    status = _final_status(cf, stack_id, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _paths(apigw, api_id: str) -> dict:
    items = [i for page in apigw.get_paginator("get_resources").paginate(restApiId=api_id)
             for i in page["items"]]
    return {i["path"]: i for i in items}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateStack adding a path to a RestApi's inline OpenAPI Body updates the same API in place.

    The stack reaches UPDATE_COMPLETE with the RestApi id and root kept, and GetResources lists
    both MOCK paths, each GET under AWS_IAM authorization.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-restapi.html
    """
    cf = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-rabody-")
    api_name = ctx.unique_name("sim2real-rabody-api-")
    made = {}
    ctx.on_cleanup(lambda: "id" in made and _delete(cf, made["id"], _time(ctx, 120.0)))
    made["id"] = cf.create_stack(StackName=stack, TemplateBody=_template(api_name, ["/alpha"]),
                                 Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{stack}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        made["id"]), "StackId is not a stack ARN of this Region and account"
    status = _final_status(cf, made["id"], _time(ctx, 240.0))
    assert status == "CREATE_COMPLETE", f"create ended {status!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=made["id"])["Stacks"][0]["Outputs"]}
    api_id, root_id = out["ApiId"], out["RootId"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"RestApi id {api_id!r}"
    assert re.fullmatch(r"[a-z0-9]{10}", root_id), f"root resource id {root_id!r}"

    listed = [a for page in apigw.get_paginator("get_rest_apis").paginate()
              for a in page["items"] if a["name"] == api_name]
    assert [a["id"] for a in listed] == [api_id], f"GetRestApis by name {listed!r}"
    first = _paths(apigw, api_id)
    assert sorted(first) == ["/", "/alpha"], f"paths after create {sorted(first)!r}"

    cf.update_stack(StackName=made["id"],
                    TemplateBody=_template(api_name, ["/alpha", "/beta"]))
    status = _final_status(cf, made["id"], _time(ctx, 240.0))
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=made["id"])["Stacks"][0]["Outputs"]}
    assert (out["ApiId"], out["RootId"]) == (api_id, root_id), (
        "the update replaced the RestApi or its root resource"
    )
    assert apigw.get_rest_api(restApiId=api_id)["name"] == api_name, "RestApi name changed"

    second = _paths(apigw, api_id)
    assert sorted(second) == ["/", "/alpha", "/beta"], f"paths after update {sorted(second)!r}"
    for path in ("/alpha", "/beta"):
        method = apigw.get_method(restApiId=api_id, resourceId=second[path]["id"],
                                  httpMethod="GET")
        got = (method["authorizationType"], method["methodIntegration"]["type"])
        assert got == ("AWS_IAM", "MOCK"), f"GET {path} reads {got!r}"

    _delete(cf, made["id"], _time(ctx, 120.0))
    try:
        apigw.get_rest_api(restApiId=api_id)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"],
               exc.response["Error"]["Message"].replace(ctx.account, "<account>"))
        assert got == (
            "NotFoundException", f"Invalid API identifier specified <account>:{api_id}"), (
            f"RestApi read after stack delete {got!r}"
        )
    else:
        raise AssertionError("the RestApi still answers after its stack was deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
