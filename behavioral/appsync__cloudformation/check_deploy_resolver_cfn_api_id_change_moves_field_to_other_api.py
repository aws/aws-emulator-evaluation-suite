"""deploy-resolver-cfn-api-id-change-moves-field-to-other-api."""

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

CHECK = "deploy-resolver-cfn-api-id-change-moves-field-to-other-api"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
#: Bounds a hung stack transition; an AppSync stack settles in well under a minute.
_SETTLE_LIMIT_S = 600.0
#: A just-created or just-removed resolver can take a moment to show on the endpoint.
_SERVE_LIMIT_S = 120.0
_PAUSE_S = 3.0

_SDL = "type Query {\n  where: String\n}\n\nschema {\n  query: Query\n}\n"
_JS = (
    "export function request(ctx) {\n  return {};\n}\n\n"
    "export function response(ctx) {\n  return 'resolved';\n}\n"
)
_ASK = "query Ask { where }"


def _template(prefix: str) -> str:
    """Two APIs with the same schema and NONE source; Query.where's ApiId follows Home."""
    on_north = {"Fn::GetAtt": ["North", "ApiId"]}
    on_south = {"Fn::GetAtt": ["South", "ApiId"]}
    resources: dict = {}
    outputs: dict = {}
    for logical, ref in (("North", on_north), ("South", on_south)):
        resources[logical] = {
            "Type": "AWS::AppSync::GraphQLApi",
            "Properties": {
                "Name": f"{prefix}-{logical.lower()}",
                "AuthenticationType": "AWS_IAM",
                "Tags": _LABEL,
            },
        }
        resources[f"{logical}Sdl"] = {
            "Type": "AWS::AppSync::GraphQLSchema",
            "Properties": {"ApiId": ref, "Definition": _SDL},
        }
        resources[f"{logical}Blank"] = {
            "Type": "AWS::AppSync::DataSource",
            "Properties": {"ApiId": ref, "Name": "blank", "Type": "NONE"},
        }
        outputs[f"{logical}Id"] = {"Value": ref}
        outputs[f"{logical}Url"] = {"Value": {"Fn::GetAtt": [logical, "GraphQLUrl"]}}
    resources["Where"] = {
        "Type": "AWS::AppSync::Resolver",
        "DependsOn": ["NorthSdl", "SouthSdl", "NorthBlank", "SouthBlank"],
        "Properties": {
            "ApiId": {"Fn::If": ["AtSouth", on_south, on_north]},
            "TypeName": "Query",
            "FieldName": "where",
            "DataSourceName": "blank",
            "Kind": "UNIT",
            "Runtime": {"Name": "APPSYNC_JS", "RuntimeVersion": "1.0.0"},
            "Code": _JS,
        },
    }
    outputs["WhereArn"] = {"Value": {"Fn::GetAtt": ["Where", "ResolverArn"]}}
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Parameters": {
                "Home": {"Type": "String", "AllowedValues": ["north", "south"], "Default": "north"}
            },
            "Conditions": {"AtSouth": {"Fn::Equals": [{"Ref": "Home"}, "south"]}},
            "Resources": resources,
            "Outputs": outputs,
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


def _outputs(stack: dict) -> dict:
    out = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    want = {"NorthId", "NorthUrl", "SouthId", "SouthUrl", "WhereArn"}
    assert set(out) == want, f"outputs {sorted(out)!r}"
    return out


def _tls(verify) -> ssl.SSLContext:
    """An SSL context for ``ctx.http_verify``: True, False or a CA bundle path."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _signed_query(ctx, url: str, document: str) -> tuple[int, dict]:
    """POST a SigV4-signed GraphQL request to the published endpoint; (status, body)."""
    target = ctx.endpoint_url(url)
    body = json.dumps({"query": document}).encode()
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


def _answers(ctx, url: str, want, label: str) -> None:
    """Poll ``url`` until Query.where answers ``want`` (``None``: the field has no resolver)."""
    deadline = time.monotonic() + _SERVE_LIMIT_S
    while True:
        status, body = _signed_query(ctx, url, _ASK)
        if status == 200 and body == {"data": {"where": want}}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} answered {status} {body!r}, want where={want!r}")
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
    """ApiId is create-only on AWS::AppSync::Resolver: pointing it at another API replaces the
    resolver, so the field resolves on the new API's endpoint and no longer on the old one.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-resolver.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    prefix = ctx.unique_name("sim2real-xsvc-resmove-")
    stack_name = ctx.unique_name("sim2real-xsvc-resmove-stack-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(prefix),
        Parameters=[{"ParameterKey": "Home", "ParameterValue": "north"}],
        Tags=_LABEL,
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    stack = _settled(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )
    before = _outputs(stack)
    north, south = before["NorthId"], before["SouthId"]
    north_arn = appsync.get_graphql_api(apiId=north)["graphqlApi"]["arn"]
    south_arn = appsync.get_graphql_api(apiId=south)["graphqlApi"]["arn"]
    assert before["WhereArn"] == f"{north_arn}/types/Query/resolvers/where", (
        "the resolver's ARN is not under the north API it was created in"
    )
    # Twin control: the same schema on both, the field resolved only where the resolver is.
    _answers(ctx, before["NorthUrl"], "resolved", "north before the move")
    _answers(ctx, before["SouthUrl"], None, "south before the move")

    cfn.update_stack(
        StackName=stack_id,
        UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "Home", "ParameterValue": "south"}],
        Tags=_LABEL,
    )
    stack = _settled(cfn, stack_id)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"update ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )
    after = _outputs(stack)
    assert (after["NorthId"], after["SouthId"]) == (north, south), "an API changed id on the move"
    assert after["WhereArn"] == f"{south_arn}/types/Query/resolvers/where", (
        "the replacement resolver's ARN is not under the south API"
    )
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Where")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert physical == after["WhereArn"], "the stack does not track the replacement resolver"
    moved = appsync.get_resolver(apiId=south, typeName="Query", fieldName="where")["resolver"]
    assert moved["resolverArn"] == after["WhereArn"], "GetResolver on south has a different ARN"
    old = _refusal(lambda: appsync.get_resolver(apiId=north, typeName="Query", fieldName="where"))
    assert old == ("NotFoundException", "No resolver found."), (
        f"GetResolver on the north API after the move answered {old!r}"
    )
    _answers(ctx, after["SouthUrl"], "resolved", "south after the move")
    _answers(ctx, after["NorthUrl"], None, "north after the move")

    _drop_stack(cfn, stack_id)
    for api_id in (north, south):
        gone = _refusal(lambda a=api_id: appsync.get_graphql_api(apiId=a))
        assert gone == ("NotFoundException", "API not found."), (
            f"GetGraphqlApi after the stack delete answered {gone!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
