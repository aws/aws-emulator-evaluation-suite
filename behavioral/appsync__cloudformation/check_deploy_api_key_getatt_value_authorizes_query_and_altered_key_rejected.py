"""deploy-api-key-getatt-value-authorizes-query-and-altered-key-rejected."""
from __future__ import annotations

import json
import time

import requests

from behavioral_harness import tags

CHECK = "deploy-api-key-getatt-value-authorizes-query-and-altered-key-rejected"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_TERMINAL_FAIL = {
    "CREATE_FAILED",
    "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED",
    "DELETE_COMPLETE",
    "DELETE_FAILED",
}


def _template(api_name: str) -> str:
    """An API-key GraphQL API with one NONE-backed field, exposing the key's attributes as outputs."""
    api_id = {"Fn::GetAtt": ["Api", "ApiId"]}
    outputs = {
        "ApiId": {"Value": api_id},
        "Url": {"Value": {"Fn::GetAtt": ["Api", "GraphQLUrl"]}},
        "MintedKey": {"Value": {"Fn::GetAtt": ["Key", "ApiKey"]}},
        "MintedKeyId": {"Value": {"Fn::GetAtt": ["Key", "ApiKeyId"]}},
        "MintedKeyArn": {"Value": {"Fn::GetAtt": ["Key", "Arn"]}},
    }
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Api": {
                    "Type": "AWS::AppSync::GraphQLApi",
                    "Properties": {
                        "Name": api_name,
                        "AuthenticationType": "API_KEY",
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                },
                "Schema": {
                    "Type": "AWS::AppSync::GraphQLSchema",
                    "Properties": {"ApiId": api_id, "Definition": "type Query { beacon: String }"},
                },
                "Local": {
                    "Type": "AWS::AppSync::DataSource",
                    "Properties": {"ApiId": api_id, "Name": "localBeacon", "Type": "NONE"},
                },
                "BeaconResolver": {
                    "Type": "AWS::AppSync::Resolver",
                    "DependsOn": ["Schema", "Local"],
                    "Properties": {
                        "ApiId": api_id,
                        "TypeName": "Query",
                        "FieldName": "beacon",
                        "DataSourceName": "localBeacon",
                        "RequestMappingTemplate": '{"version": "2018-05-29", "payload": "lit"}',
                        "ResponseMappingTemplate": "$util.toJson($ctx.result)",
                    },
                },
                "Key": {
                    "Type": "AWS::AppSync::ApiKey",
                    "Properties": {"ApiId": api_id, "Description": "sim2real stack key"},
                },
            },
            "Outputs": outputs,
        }
    )


def _ask(ctx, url: str, key: str) -> requests.Response:
    """POST the beacon query to the published GraphQL URL with ``key`` as x-api-key."""
    return requests.post(
        ctx.endpoint_url(url),
        json={"query": "query { beacon }"},
        headers={"x-api-key": key},
        verify=ctx.http_verify,
        timeout=30,
    )


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; a failed delete raises from the waiter."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _settled(cfn, stack_id: str) -> dict:
    """Poll the stack until its status is no longer in progress, then require CREATE_COMPLETE."""
    deadline = time.monotonic() + 300
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        status = stack["StackStatus"]
        if status == "CREATE_COMPLETE":
            return stack
        assert status not in _TERMINAL_FAIL, f"the stack ended {status!r}, not CREATE_COMPLETE"
        assert time.monotonic() < deadline, f"the stack was still {status!r} after 300s"
        time.sleep(2)


def _all_keys(appsync, api_id: str) -> list[dict]:
    keys: list[dict] = []
    req = {"apiId": api_id}
    while True:
        resp = appsync.list_api_keys(**req)
        keys.extend(resp["apiKeys"])
        if not resp.get("nextToken"):
            return keys
        req["nextToken"] = resp["nextToken"]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Fn::GetAtt ApiKey, ApiKeyId and Arn on an AWS::AppSync::ApiKey read the key AppSync minted;
    that value authorizes a GraphQL query, and the same key with one character altered is refused.
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack_name = ctx.unique_name("sim2real-keyatt-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(ctx.unique_name("sim2real-keyatt-api-")),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    outputs = {o["OutputKey"]: o["OutputValue"] for o in _settled(cfn, stack_id)["Outputs"]}

    api_id = outputs["ApiId"]
    keys = _all_keys(appsync, api_id)
    assert len(keys) == 1, f"the stack's API holds {len(keys)} API key(s), expected the one declared"
    minted = keys[0]
    assert minted["description"] == "sim2real stack key", (
        f"the API's key has description {minted['description']!r}, not the template's"
    )
    # The key value is a credential: compare it, never print it.
    assert outputs["MintedKey"] == minted["id"], (
        "GetAtt ApiKey is not the key ListApiKeys reports for the stack's API "
        f"(lengths {len(outputs['MintedKey'])} and {len(minted['id'])})"
    )
    assert outputs["MintedKeyId"] == minted["id"], (
        "GetAtt ApiKeyId is not the id ListApiKeys reports for the stack's API "
        f"(lengths {len(outputs['MintedKeyId'])} and {len(minted['id'])})"
    )
    want_arn = f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/apikeys/{minted['id']}"
    assert outputs["MintedKeyArn"] == want_arn, (
        "GetAtt Arn is not arn:aws:appsync:<region>:<account>:apis/<api>/apikeys/<key> for this "
        f"account, region, API and key; it has {outputs['MintedKeyArn'].count('/')} separator(s)"
    )

    allowed = _ask(ctx, outputs["Url"], outputs["MintedKey"])
    assert allowed.status_code == 200, (
        f"a query with the GetAtt key answered {allowed.status_code}: {allowed.text[:300]!r}"
    )
    assert allowed.json() == {"data": {"beacon": "lit"}}, (
        f"a query with the GetAtt key returned {allowed.json()!r}, expected beacon 'lit'"
    )

    # Same length and alphabet, one character changed: only the minted value is a credential.
    key = outputs["MintedKey"]
    altered = key[:-1] + ("b" if key[-1] == "a" else "a")
    denied = _ask(ctx, outputs["Url"], altered)
    assert denied.status_code == 401, (
        f"a query with an altered key answered {denied.status_code}: {denied.text[:300]!r}"
    )
    assert denied.json() == {
        "errors": [
            {"errorType": "UnauthorizedException", "message": "You are not authorized to make this call."}
        ]
    }, f"a query with an altered key returned {denied.json()!r}"

    again = _ask(ctx, outputs["Url"], outputs["MintedKey"])
    assert again.status_code == 200 and again.json() == {"data": {"beacon": "lit"}}, (
        f"after the refused query the GetAtt key answered {again.status_code}: {again.text[:300]!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
