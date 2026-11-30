"""deploy-graphql-api-cfn-getatt-api-id-unsigned-query-rejected."""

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

CHECK = "deploy-graphql-api-cfn-getatt-api-id-unsigned-query-rejected"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
#: Bounds a hung stack transition; an AppSync stack settles in well under a minute.
_SETTLE_LIMIT_S = 600.0
#: A just-created resolver can take a moment before the endpoint serves it.
_SERVE_LIMIT_S = 120.0
_PAUSE_S = 3.0

_SDL = "type Query {\n  owner(tag: String!): String\n}\n\nschema {\n  query: Query\n}\n"
_JS = (
    "export function request(ctx) {\n  return {};\n}\n\n"
    "export function response(ctx) {\n  return 'owner:' + ctx.args.tag;\n}\n"
)
_ASK = "query Who($t: String!) { owner(tag: $t) }"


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
                "Owner": {
                    "Type": "AWS::AppSync::Resolver",
                    "DependsOn": ["Sdl", "Blank"],
                    "Properties": {
                        "ApiId": api_id,
                        "TypeName": "Query",
                        "FieldName": "owner",
                        "DataSourceName": "blank",
                        "Kind": "UNIT",
                        "Runtime": {"Name": "APPSYNC_JS", "RuntimeVersion": "1.0.0"},
                        "Code": _JS,
                    },
                },
            },
            "Outputs": {
                "ApiId": {"Value": api_id},
                "Endpoint": {"Value": {"Fn::GetAtt": ["Graph", "GraphQLUrl"]}},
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


def _post(ctx, url: str, tag: str, *, signed: bool) -> tuple[int, dict]:
    """POST the query to the published endpoint, SigV4-signed or bare; (status, body)."""
    target = ctx.endpoint_url(url)
    body = json.dumps({"query": _ASK, "variables": {"t": tag}}).encode()
    headers = {"Content-Type": "application/json"}
    if signed:
        keys = ctx.subprocess_env()
        assert keys.get("AWS_ACCESS_KEY_ID"), "ctx.subprocess_env() exposes no signing keys"
        creds = Credentials(
            keys["AWS_ACCESS_KEY_ID"], keys["AWS_SECRET_ACCESS_KEY"], keys.get("AWS_SESSION_TOKEN")
        )
        signing = AWSRequest(method="POST", url=target, data=body, headers=headers)
        SigV4Auth(creds, "appsync", ctx.region).add_auth(signing)
        headers = dict(signing.headers)
    request = urllib.request.Request(target, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _served(ctx, url: str, tag: str) -> None:
    """Poll with signed requests until the endpoint answers 200 with ``want`` as its data."""
    deadline = time.monotonic() + _SERVE_LIMIT_S
    while True:
        want = {"owner": f"owner:{tag}"}
        status, body = _post(ctx, url, tag, signed=True)
        if status == 200 and body == {"data": want}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"signed query answered {status} {body!r}, want data={want!r}")
        time.sleep(_PAUSE_S)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """GetAtt ApiId on a CloudFormation AWS_IAM AppSync API is the id AppSync serves it under; its
    GraphQLUrl refuses an unsigned query with 401 UnauthorizedException and serves a signed one.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-graphqlapi.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-xsvc-apiid-")
    stack_name = ctx.unique_name("sim2real-xsvc-apiid-stack-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(api_name), Tags=_LABEL
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    stack = _settled(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )
    out = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert set(out) == {"ApiId", "Endpoint"}, f"outputs {sorted(out)!r}"
    api_id, url = out["ApiId"], out["Endpoint"]

    held = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert held["apiId"] == api_id, "GetGraphqlApi by GetAtt ApiId returned another API"
    assert (held["name"], held["authenticationType"]) == (api_name, "AWS_IAM"), (
        f"GetGraphqlApi reports authenticationType {held['authenticationType']!r}"
    )
    assert held["uris"]["GRAPHQL"] == url, "GetAtt GraphQLUrl is not the API's GRAPHQL uri"

    # Positive control: a signed query is served.
    tag = ctx.unique_name("t-")
    _served(ctx, url, tag)

    status, body = _post(ctx, url, tag, signed=False)
    errors = [(e.get("errorType"), e.get("message")) for e in body.get("errors", [])]
    want = [("UnauthorizedException", "You are not authorized to make this call.")]
    assert (status, errors) == (401, want), (
        f"unsigned query answered {status} with errors {errors!r}, want 401 {want!r}"
    )
    assert "data" not in body, f"the refused query still returned data: {body.get('data')!r}"

    # The same query, signed, is still served after the refusal.
    _served(ctx, url, tag)

    _drop_stack(cfn, stack_id)
    gone = _refusal(lambda: appsync.get_graphql_api(apiId=api_id))
    assert gone == ("NotFoundException", "API not found."), (
        f"GetGraphqlApi after the stack delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
