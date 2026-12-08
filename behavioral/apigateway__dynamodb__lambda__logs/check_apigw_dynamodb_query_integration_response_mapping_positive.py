"""apigw-dynamodb-query-integration-response-mapping-positive."""
from __future__ import annotations

import json
import time
from typing import Any

import requests

from behavioral_harness import tags

CHECK = "apigw-dynamodb-query-integration-response-mapping-positive"
GROUP = "data-format"
SERVICES = ["apigateway", "dynamodb", "lambda", "logs"]

_REQUEST_TEMPLATE_QUERY = """{
  "TableName": "__TABLE__",
  "ConsistentRead": true,
  "KeyConditionExpression": "pk = :pk",
  "ExpressionAttributeValues": {
    ":pk": {"S": "$input.path('$.pk')"}
  }
}"""

_RESPONSE_TEMPLATE_QUERY = """#set($items = $input.path('$.Items'))
{
  "results": [
#foreach($item in $items)
    {"pk": "$item.pk.S", "sk": "$item.sk.S", "value": "$item.value.S"}#if($foreach.hasNext),#end
#end
  ]
}"""


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:e2e", "concern:representation", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Query results via a direct DynamoDB AWS-integration are reshaped by the response mapping template."""
    table = _create_table(
        ctx,
        [{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        [{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}],
    )
    ddb = ctx.client("dynamodb")
    pk = ctx.unique_name("sim2real-pk-")
    ddb.put_item(TableName=table["name"], Item={"pk": {"S": pk}, "sk": {"S": "a"}, "value": {"S": "first"}})
    ddb.put_item(TableName=table["name"], Item={"pk": {"S": pk}, "sk": {"S": "b"}, "value": {"S": "second"}})

    role_arn = _create_apigw_role(ctx, table["arn"], ["dynamodb:Query"])
    api_id, root_id = _create_rest_api(ctx)
    req_template = _REQUEST_TEMPLATE_QUERY.replace("__TABLE__", table["name"])
    resource_id = _add_dynamodb_method(
        ctx, api_id, root_id, "items", "POST", "Query", role_arn,
        req_template, [("200", None, _RESPONSE_TEMPLATE_QUERY)], ["200"],
    )

    body = json.dumps({"pk": pk})
    result = _poll_until(
        lambda: _invoke(ctx, api_id, resource_id, "POST", body),
        # The one default integration response maps any DynamoDB answer to 200; a just-created
        # role's refusal only shows in the body.
        lambda r: r["status"] == 200 and _error_type(r["body"]) is None,
        timeout_s=120.0,
        interval_s=3.0,
    )
    assert result["status"] == 200, result["body"]
    payload = json.loads(result["body"])
    results = payload["results"]
    assert len(results) == 2, f"expected 2 rows from the Query response mapping, got {results!r}"
    by_sk = {r["sk"]: r["value"] for r in results}
    assert by_sk == {"a": "first", "b": "second"}, (
        f"response mapping did not reshape both DynamoDB items correctly, got {by_sk!r}"
    )
    assert all(r["pk"] == pk for r in results), (
        f"response mapping's pk field did not match the queried partition key {pk!r}: {results!r}"
    )

    stage_url = _deploy_stage(ctx, api_id)
    served = _stage_post(ctx, f"{stage_url}/items", body, want=200)
    assert json.loads(served[1]) == payload, (
        f"the deployed stage must return the same mapped Query result as TestInvokeMethod "
        f"{payload!r}, got {served!r}"
    )


def _uname(ctx: Any, kind: str) -> str:
    return ctx.unique_name(f"sim2real-apigwddb-{kind}-")


def _create_table(ctx, key_schema, attr_defs) -> dict[str, str]:
    ddb = ctx.client("dynamodb")
    name = _uname(ctx, "tbl")
    ddb.create_table(
        TableName=name,
        KeySchema=key_schema,
        AttributeDefinitions=attr_defs,
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    arn = ddb.describe_table(TableName=name)["Table"]["TableArn"]
    return {"name": name, "arn": arn}


def _create_apigw_role(ctx, resource_arn: str, actions: list[str]) -> str:
    iam = ctx.client("iam")
    role_name = _uname(ctx, "role")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    if actions:
        policy_name = _uname(ctx, "policy")
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource_arn}],
        }
        iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(policy_doc))
        ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return role_arn


def _create_rest_api(ctx) -> tuple[str, str]:
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(name=_uname(ctx, "api"))["id"]
    ctx.on_cleanup(lambda: apigw.delete_rest_api(restApiId=api_id))
    root_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    return api_id, root_id


def _add_dynamodb_method(
    ctx,
    api_id: str,
    parent_id: str,
    path_part: str,
    http_method: str,
    action: str,
    role_arn: str,
    request_template: str,
    integration_responses: list[tuple[str, str | None, str | None]],
    method_status_codes: list[str],
) -> str:
    apigw = ctx.client("apigateway")
    resource_id = apigw.create_resource(restApiId=api_id, parentId=parent_id, pathPart=path_part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=resource_id, httpMethod=http_method, authorizationType="NONE")
    uri = f"arn:aws:apigateway:{ctx.region}:dynamodb:action/{action}"
    apigw.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=http_method,
        type="AWS",
        integrationHttpMethod="POST",
        uri=uri,
        credentials=role_arn,
        requestTemplates={"application/json": request_template},
        passthroughBehavior="NEVER",
    )
    for status_code, selection_pattern, resp_template in integration_responses:
        kwargs: dict[str, Any] = dict(
            restApiId=api_id, resourceId=resource_id, httpMethod=http_method, statusCode=status_code,
        )
        if selection_pattern is not None:
            kwargs["selectionPattern"] = selection_pattern
        if resp_template is not None:
            kwargs["responseTemplates"] = {"application/json": resp_template}
        apigw.put_integration_response(**kwargs)
    for status_code in method_status_codes:
        apigw.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod=http_method, statusCode=status_code)
    return resource_id


def _invoke(ctx, api_id: str, resource_id: str, http_method: str, body: str) -> dict[str, Any]:
    apigw = ctx.client("apigateway")
    resp = apigw.test_invoke_method(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=http_method,
        body=body,
        headers={"Content-Type": "application/json"},
    )
    return {"status": resp["status"], "body": resp["body"]}


def _poll_until(probe, predicate, timeout_s: float = 60.0, interval_s: float = 3.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


def _error_type(body: str) -> str | None:
    """The ``__type`` of a DynamoDB error body, or None for a body that is not one."""
    try:
        return json.loads(body).get("__type")
    except (TypeError, ValueError, AttributeError):
        return None


def _deploy_stage(ctx, api_id: str) -> str:
    """Deploy the API to a stage and return its invoke URL."""
    apigw = ctx.client("apigateway")
    apigw.create_deployment(restApiId=api_id, stageName="live")
    ctx.on_cleanup(lambda: apigw.delete_stage(restApiId=api_id, stageName="live"))
    return ctx.api_url(api_id, "live")


def _stage_post(ctx, url: str, body: str, want: int, timeout_s: float = 120.0) -> tuple[int, str]:
    """POST body to the deployed stage until it answers ``want``; a new stage answers 403 or 404 first."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            resp = requests.post(url, data=body, headers={"Content-Type": "application/json"},
                                 timeout=20, verify=ctx.http_verify)
            last = (resp.status_code, resp.text)
        except requests.ConnectionError as exc:
            last = (None, repr(exc))
        if last[0] == want:
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"POST {url} never answered {want} within {timeout_s}s; last={last!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
