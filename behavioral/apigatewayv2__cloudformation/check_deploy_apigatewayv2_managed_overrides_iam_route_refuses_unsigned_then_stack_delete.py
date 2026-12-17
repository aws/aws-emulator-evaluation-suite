"""deploy-apigatewayv2-managed-overrides-iam-route-refuses-unsigned-then-stack-delete."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-managed-overrides-iam-route-refuses-unsigned-then-stack-delete"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

# The twin fronts a function that answers with the path it was invoked for; the overridden API
# proxies to the twin, so a request its IAM route refuses never reaches either.
_ROUTED_SOURCE = """import json


def handler(event, context):
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps({"routed": event.get("rawPath")})}
"""
_STAGE_VARS = {"tier": "blue", "build": "seventeen"}
_ROUTE_SETTINGS = {"DetailedMetricsEnabled": True, "ThrottlingBurstLimit": 7,
                   "ThrottlingRateLimit": 3.0}


def _template(api_name, twin_name, note):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "RoutedRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow",
                                   "Principal": {"Service": "lambda.amazonaws.com"},
                                   "Action": "sts:AssumeRole"}],
                },
            }},
            "RoutedFunction": {"Type": "AWS::Lambda::Function", "Properties": {
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Timeout": 10,
                "Role": {"Fn::GetAtt": ["RoutedRole", "Arn"]},
                "Code": {"ZipFile": _ROUTED_SOURCE},
            }},
            "Gateway": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": api_name,
                "ProtocolType": "HTTP",
                "Target": {"Fn::GetAtt": ["OpenTwin", "ApiEndpoint"]},
            }},
            "OpenTwin": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": twin_name,
                "ProtocolType": "HTTP",
                "Target": {"Fn::GetAtt": ["RoutedFunction", "Arn"]},
            }},
            "TwinInvoke": {"Type": "AWS::Lambda::Permission", "Properties": {
                "Action": "lambda:InvokeFunction",
                "FunctionName": {"Ref": "RoutedFunction"},
                "Principal": "apigateway.amazonaws.com",
                "SourceArn": {"Fn::Sub": "arn:${AWS::Partition}:execute-api:${AWS::Region}:"
                                         "${AWS::AccountId}:${OpenTwin}/*"},
            }},
            "Overrides": {"Type": "AWS::ApiGatewayV2::ApiGatewayManagedOverrides", "Properties": {
                "ApiId": {"Ref": "Gateway"},
                "Route": {"AuthorizationType": "AWS_IAM", "OperationName": "signedOnly"},
                "Integration": {"Description": f"{note} integration", "TimeoutInMillis": 12000,
                                "IntegrationMethod": "GET"},
                "Stage": {"Description": f"{note} stage", "StageVariables": _STAGE_VARS,
                          "DefaultRouteSettings": _ROUTE_SETTINGS},
            }},
        },
        "Outputs": {
            "GatewayRef": {"Value": {"Ref": "Gateway"}},
            "GatewayEndpoint": {"Value": {"Fn::GetAtt": ["Gateway", "ApiEndpoint"]}},
            "TwinRef": {"Value": {"Ref": "OpenTwin"}},
            "TwinEndpoint": {"Value": {"Fn::GetAtt": ["OpenTwin", "ApiEndpoint"]}},
            "OverridesRef": {"Value": {"Ref": "Overrides"}},
            "OverridesId": {"Value": {"Fn::GetAtt": ["Overrides", "Id"]}},
        },
    })


def _tls(verify):
    """An SSL context honouring ctx.http_verify: verified, unverified, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _unsigned_get(url, verify):
    """``(status, parsed JSON body)`` of a GET carrying no credentials."""
    try:
        with urllib.request.urlopen(url, timeout=20, context=_tls(verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw or b"null")
        except ValueError:
            return err.code, raw.decode("utf-8", "replace")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Managed overrides reshape a quick-created HTTP API's route, integration and $default stage.

    Each override reads back through API Gateway, the IAM route refuses an unsigned caller that a
    twin API without the override routes to its integration, and the stack delete removes both.
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    api_name = ctx.unique_name("sim2real-xsvc-mgov-api-")
    twin_name = ctx.unique_name("sim2real-xsvc-mgov-twin-")
    note = ctx.unique_name("sim2real-mgov-")

    stack_id = create_stack(ctx, cf=cfn, name=ctx.unique_name("sim2real-xsvc-mgov-stk-"),
                            template=_template(api_name, twin_name, note),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Overrides"
    )["StackResourceDetail"]["PhysicalResourceId"]

    # The overrides resource is keyed by the API it reshapes: Ref, GetAtt Id and physical id agree,
    # and that API is the one GetApis lists under the templated name.
    listed = until(lambda: [a["ApiId"] for a in paginate(agw, "get_apis", "Items")
                            if a["Name"] == api_name], bool)
    assert listed == [out["GatewayRef"]], f"GetApis by name {listed!r}, Ref {out['GatewayRef']!r}"
    ids = (physical, out["OverridesRef"], out["OverridesId"])
    assert ids == (listed[0],) * 3, f"physical id, Ref, GetAtt Id {ids!r} vs ApiId {listed[0]!r}"

    api = agw.get_api(ApiId=physical)
    got_api = (api["Name"], api["ProtocolType"], api["ApiEndpoint"])
    assert got_api == (api_name, "HTTP", out["GatewayEndpoint"]), f"GetApi read {got_api!r}"

    routes = paginate(agw, "get_routes", "Items", ApiId=physical)
    got_routes = [(r["RouteKey"], r.get("AuthorizationType"), r.get("OperationName"),
                   r.get("ApiGatewayManaged")) for r in routes]
    assert got_routes == [("$default", "AWS_IAM", "signedOnly", True)], f"routes {got_routes!r}"

    integrations = paginate(agw, "get_integrations", "Items", ApiId=physical)
    got_int = [(i.get("IntegrationType"), i.get("IntegrationUri"), i.get("IntegrationMethod"),
                i.get("TimeoutInMillis"), i.get("Description"), i.get("ApiGatewayManaged"))
               for i in integrations]
    want_int = [("HTTP_PROXY", out["TwinEndpoint"], "GET", 12000, f"{note} integration", True)]
    assert got_int == want_int, f"integrations {got_int!r}, expected {want_int!r}"
    target = routes[0].get("Target")
    assert target == f"integrations/{integrations[0]['IntegrationId']}", f"route target {target!r}"

    stage = agw.get_stage(ApiId=physical, StageName="$default")
    got_stage = (stage.get("Description"), stage.get("StageVariables"),
                 stage.get("DefaultRouteSettings"), stage.get("AutoDeploy"),
                 stage.get("ApiGatewayManaged"))
    want_stage = (f"{note} stage", _STAGE_VARS, _ROUTE_SETTINGS, True, True)
    assert got_stage == want_stage, f"$default stage {got_stage!r}, expected {want_stage!r}"

    # The twin keeps its quick-create route: no authorization.
    twin_routes = [(r["RouteKey"], r.get("AuthorizationType"))
                   for r in paginate(agw, "get_routes", "Items", ApiId=out["TwinRef"])]
    assert twin_routes == [("$default", "NONE")], f"twin routes {twin_routes!r}"

    # The route override is live on the data plane once the stage auto-deploys it.
    url = ctx.stage_url(out["GatewayEndpoint"], "$default") + "/probe"
    served = until(lambda: _unsigned_get(url, ctx.http_verify), lambda r: r[0] == 403, 120.0)
    assert served == (403, {"message": "Forbidden"}), f"unsigned GET answered {served!r}"

    # The same unsigned request to the twin is admitted and answered by its function.
    twin_url = ctx.stage_url(out["TwinEndpoint"], "$default") + "/probe"
    routed = until(lambda: _unsigned_get(twin_url, ctx.http_verify), lambda r: r[0] == 200, 120.0)
    want_routed = (200, {"routed": "/probe"})
    assert routed == want_routed, f"twin unsigned GET answered {routed!r}, expected {want_routed!r}"

    delete_stack(cfn, stack_id)
    api_gone = ("NotFoundException", f"Invalid API identifier specified {ctx.account}:{physical}")
    until_raises(lambda: agw.get_api(ApiId=physical))
    expect_error(lambda: agw.get_api(ApiId=physical), *api_gone)
    twin_gone = ("NotFoundException",
                 f"Invalid API identifier specified {ctx.account}:{out['TwinRef']}")
    until_raises(lambda: agw.get_api(ApiId=out["TwinRef"]))
    expect_error(lambda: agw.get_api(ApiId=out["TwinRef"]), *twin_gone)
    left = [a["ApiId"] for a in paginate(agw, "get_apis", "Items")
            if a["Name"] in (api_name, twin_name)]
    assert left == [], f"GetApis still lists a deleted API: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
