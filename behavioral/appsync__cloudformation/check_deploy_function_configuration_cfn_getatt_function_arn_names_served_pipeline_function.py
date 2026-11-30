"""deploy-function-configuration-cfn-getatt-function-arn-names-served-pipeline-function."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-function-configuration-cfn-getatt-function-arn-names-served-pipeline-function"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
#: Bounds a hung stack transition; an AppSync stack settles in well under a minute.
_SETTLE_LIMIT_S = 600.0
#: A just-created resolver can take a moment before the endpoint serves it.
_SERVE_LIMIT_S = 120.0
_PAUSE_S = 3.0

_SDL = "type Query {\n  shout(word: String!): String\n}\n\nschema {\n  query: Query\n}\n"
#: The function upper-cases the argument; the resolver around it adds a prefix and a suffix.
_STEP_JS = (
    "export function request(ctx) {\n  return {};\n}\n\n"
    "export function response(ctx) {\n  return ctx.args.word.toUpperCase();\n}\n"
)
_PIPE_JS = (
    "export function request(ctx) {\n  return {};\n}\n\n"
    "export function response(ctx) {\n  return '<' + ctx.prev.result + '>';\n}\n"
)
_RUNTIME = {"Name": "APPSYNC_JS", "RuntimeVersion": "1.0.0"}


def _template(api_name: str) -> str:
    api_id = {"Fn::GetAtt": ["Graph", "ApiId"]}
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Graph": {
                    "Type": "AWS::AppSync::GraphQLApi",
                    "Properties": {
                        "Name": api_name,
                        "AuthenticationType": "AWS_IAM",
                        "Tags": _LABEL,
                    },
                },
                "Sdl": {
                    "Type": "AWS::AppSync::GraphQLSchema",
                    "Properties": {"ApiId": api_id, "Definition": _SDL},
                },
                "Blank": {
                    "Type": "AWS::AppSync::DataSource",
                    "Properties": {"ApiId": api_id, "Name": "blank", "Type": "NONE"},
                },
                "Upper": {
                    "Type": "AWS::AppSync::FunctionConfiguration",
                    "DependsOn": ["Blank"],
                    "Properties": {
                        "ApiId": api_id,
                        "Name": "upper",
                        "DataSourceName": "blank",
                        "Runtime": _RUNTIME,
                        "Code": _STEP_JS,
                    },
                },
                "Shout": {
                    "Type": "AWS::AppSync::Resolver",
                    "DependsOn": ["Sdl"],
                    "Properties": {
                        "ApiId": api_id,
                        "TypeName": "Query",
                        "FieldName": "shout",
                        "Kind": "PIPELINE",
                        "PipelineConfig": {
                            "Functions": [{"Fn::GetAtt": ["Upper", "FunctionId"]}]
                        },
                        "Runtime": _RUNTIME,
                        "Code": _PIPE_JS,
                    },
                },
            },
            "Outputs": {
                "Graph": {"Value": api_id},
                "Endpoint": {"Value": {"Fn::GetAtt": ["Graph", "GraphQLUrl"]}},
                "UpperArn": {"Value": {"Fn::GetAtt": ["Upper", "FunctionArn"]}},
                "UpperId": {"Value": {"Fn::GetAtt": ["Upper", "FunctionId"]}},
            },
        }
    )


def _refusal(call) -> tuple[str, str]:
    """The (code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _settled(cfn, stack_id: str) -> dict:
    """The stack once no ``*_IN_PROGRESS`` status remains (REVIEW_IN_PROGRESS included)."""
    deadline = time.monotonic() + _SETTLE_LIMIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_SETTLE_LIMIT_S}s")
        time.sleep(_PAUSE_S)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete by stack id (a no-op once deleted) and require DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    stack = _settled(cfn, stack_id)
    if stack["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(
            f"stack delete ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
        )


def _tls(verify) -> ssl.SSLContext:
    """An SSL context for ``ctx.http_verify``: True, False or a CA bundle path."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _signed_query(ctx, url: str, document: str, variables: dict) -> tuple[int, dict]:
    """POST a SigV4-signed GraphQL request to the published endpoint; (status, body)."""
    target = ctx.endpoint_url(url)
    body = json.dumps({"query": document, "variables": variables}).encode()
    keys = ctx.subprocess_env()
    assert keys.get("AWS_ACCESS_KEY_ID"), "ctx.subprocess_env() exposes no signing keys"
    creds = Credentials(
        keys["AWS_ACCESS_KEY_ID"], keys["AWS_SECRET_ACCESS_KEY"], keys.get("AWS_SESSION_TOKEN")
    )
    signing = AWSRequest(
        method="POST", url=target, data=body, headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signing)
    request = urllib.request.Request(target, data=body, method="POST", headers=dict(signing.headers))
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _served(ctx, url: str, document: str, variables: dict, want: dict) -> None:
    """Poll the endpoint until it answers 200 with ``want`` as its data."""
    deadline = time.monotonic() + _SERVE_LIMIT_S
    while True:
        status, body = _signed_query(ctx, url, document, variables)
        if status == 200 and body == {"data": want}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint answered {status} {body!r}, want 200 data={want!r}")
        time.sleep(_PAUSE_S)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """GetAtt FunctionArn on a CloudFormation AppSync function is the ARN AppSync mints for it,
    and the pipeline resolver built from its FunctionId runs that function on the live endpoint.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-functionconfiguration.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-xsvc-fnarn-")
    stack_name = ctx.unique_name("sim2real-xsvc-fnarn-stack-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(api_name), Tags=_LABEL
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    stack = _settled(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )
    out = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert set(out) == {"Graph", "Endpoint", "UpperArn", "UpperId"}, f"outputs {sorted(out)!r}"
    api_id, function_arn, function_id = out["Graph"], out["UpperArn"], out["UpperId"]

    # The ARN is minted by AppSync under the API's own ARN.
    api_arn = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["arn"]
    assert function_arn == f"{api_arn}/functions/{function_id}", (
        "GetAtt FunctionArn is not the API's ARN followed by /functions/<GetAtt FunctionId>"
    )
    held = appsync.get_function(apiId=api_id, functionId=function_id)["functionConfiguration"]
    assert held["functionArn"] == function_arn, "GetFunction's functionArn differs from GetAtt's"
    assert (held["name"], held["dataSourceName"]) == ("upper", "blank"), (
        f"GetFunction holds name/source {(held['name'], held['dataSourceName'])!r}"
    )
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Upper")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert physical == function_arn, "the function's physical id is not its GetAtt FunctionArn"

    # The resolver built from GetAtt FunctionId is attached to that function, and runs it.
    pages = appsync.get_paginator("list_resolvers_by_function").paginate(
        apiId=api_id, functionId=function_id
    )
    users = [(r["typeName"], r["fieldName"]) for page in pages for r in page["resolvers"]]
    assert users == [("Query", "shout")], f"resolvers using the function: {users!r}"
    word = "quiet"
    _served(
        ctx,
        out["Endpoint"],
        "query Loud($w: String!) { shout(word: $w) }",
        {"w": word},
        {"shout": f"<{word.upper()}>"},
    )

    _drop_stack(cfn, stack_id)
    gone = _refusal(lambda: appsync.get_function(apiId=api_id, functionId=function_id))
    assert gone == ("NotFoundException", "API not found."), (
        f"GetFunction after the stack delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
