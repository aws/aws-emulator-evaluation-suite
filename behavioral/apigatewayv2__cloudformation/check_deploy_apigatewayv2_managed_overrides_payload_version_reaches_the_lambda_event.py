"""deploy-apigatewayv2-managed-overrides-payload-version-reaches-the-lambda-event."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-managed-overrides-payload-version-reaches-the-lambda-event"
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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----

_ECHO_SOURCE = """\
import json
import os


def handler(event, context):
    seen = {
        "tag": os.environ["ECHO_TAG"],
        "version": event.get("version"),
        "stageVariables": event.get("stageVariables"),
    }
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(seen)}
"""

_STAGE_VARS = {"palette": "teal", "shelf": "lower"}
_STAGE_VARS_AFTER = {"palette": "amber", "shelf": "lower"}


def _template(api_name, fn_name, echo_tag, stage_text, integration_text, stage_vars=_STAGE_VARS):
    """A quick-create HTTP API fronting an echo function, with its managed resources overridden.

    ``integration_text`` None leaves the managed integration without IntegrationOverrides.
    """
    overrides = {
        "ApiId": {"Ref": "EchoApi"},
        "Stage": {"Description": stage_text, "StageVariables": stage_vars},
        "Route": {"OperationName": "EchoAnything"},
    }
    if integration_text is not None:
        overrides["Integration"] = {
            "PayloadFormatVersion": "1.0",
            "TimeoutInMillis": 9000,
            "Description": integration_text,
        }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "EchoRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow",
                                   "Principal": {"Service": "lambda.amazonaws.com"},
                                   "Action": "sts:AssumeRole"}],
                },
            }},
            "EchoFunction": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name,
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Timeout": 10,
                "Role": {"Fn::GetAtt": ["EchoRole", "Arn"]},
                "Environment": {"Variables": {"ECHO_TAG": echo_tag}},
                "Code": {"ZipFile": _ECHO_SOURCE},
            }},
            "EchoApi": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": api_name,
                "ProtocolType": "HTTP",
                "Target": {"Fn::GetAtt": ["EchoFunction", "Arn"]},
            }},
            "EchoInvoke": {"Type": "AWS::Lambda::Permission", "Properties": {
                "Action": "lambda:InvokeFunction",
                "FunctionName": {"Ref": "EchoFunction"},
                "Principal": "apigateway.amazonaws.com",
                "SourceArn": {"Fn::Sub": "arn:${AWS::Partition}:execute-api:${AWS::Region}:"
                                         "${AWS::AccountId}:${EchoApi}/*"},
            }},
            "EchoOverrides": {
                "Type": "AWS::ApiGatewayV2::ApiGatewayManagedOverrides",
                "Properties": overrides,
            },
        },
        "Outputs": {
            "ApiRef": {"Value": {"Ref": "EchoApi"}},
            "ApiEndpoint": {"Value": {"Fn::GetAtt": ["EchoApi", "ApiEndpoint"]}},
            "FunctionArn": {"Value": {"Fn::GetAtt": ["EchoFunction", "Arn"]}},
            "OverridesRef": {"Value": {"Ref": "EchoOverrides"}},
            "OverridesId": {"Value": {"Fn::GetAtt": ["EchoOverrides", "Id"]}},
        },
    })


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _tls(verify):
    """An SSL context honouring ctx.http_verify: True, False or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(url, verify):
    """(status, body text) of one GET; an HTTP error status is an answer, not an exception."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _echo(url, verify):
    """The echo function's JSON answer, or None while the stage does not yet serve it."""
    status, body = _get(url, verify)
    if status != 200:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


def _apis_named(agw, name):
    return [a["ApiId"] for a in paginate(agw, "get_apis", "Items") if a["Name"] == name]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Managed overrides set the quick-create integration's payload format and the stage's variables.

    The function receives 1.0 events with them; dropping IntegrationOverrides restores the timeout
    and description but keeps format 1.0, and the stack delete removes the API.
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-mopv-")
    api_name = ctx.unique_name("sim2real-xsvc-mopv-api-")
    fn_name = ctx.unique_name("sim2real-xsvc-mopv-fn-")
    echo_tag = ctx.unique_name("sim2real-echo-")
    stage_text = ctx.unique_name("sim2real-stage-")
    integration_text = ctx.unique_name("sim2real-integ-")

    # The function's role carries no log permissions; the reap still runs after the stack is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    stack_id = create_stack(
        ctx, cf, stack, _template(api_name, fn_name, echo_tag, stage_text, integration_text),
        Capabilities=["CAPABILITY_IAM"],
    )
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="EchoOverrides"
    )["StackResourceDetail"]["PhysicalResourceId"]

    listed = until(lambda: _apis_named(agw, api_name), bool)
    assert listed == [out["ApiRef"]], f"GetApis by name {listed!r}, Api Ref {out['ApiRef']!r}"
    api_id = listed[0]
    ids = {"physical": physical, "Ref": out["OverridesRef"], "GetAtt Id": out["OverridesId"]}
    assert ids == {"physical": api_id, "Ref": api_id, "GetAtt Id": api_id}, (
        f"the overrides resource identifiers {ids!r} do not all name the API"
    )

    api = agw.get_api(ApiId=physical)
    got_api = {k: api.get(k) for k in ("ApiId", "Name", "ProtocolType", "ApiEndpoint")}
    want_api = {"ApiId": api_id, "Name": api_name, "ProtocolType": "HTTP",
                "ApiEndpoint": out["ApiEndpoint"]}
    assert got_api == want_api, f"GetApi by the overrides' physical id {got_api!r}"

    stage = agw.get_stage(ApiId=physical, StageName="$default")
    got_stage = {k: stage.get(k) for k in ("ApiGatewayManaged", "AutoDeploy", "Description",
                                           "StageVariables")}
    want_stage = {"ApiGatewayManaged": True, "AutoDeploy": True, "Description": stage_text,
                  "StageVariables": _STAGE_VARS}
    assert got_stage == want_stage, f"managed $default stage {got_stage!r}, expected {want_stage!r}"

    routes = paginate(agw, "get_routes", "Items", ApiId=physical)
    got_routes = [{k: r.get(k) for k in ("RouteKey", "OperationName", "ApiGatewayManaged")}
                  for r in routes]
    assert got_routes == [{"RouteKey": "$default", "OperationName": "EchoAnything",
                           "ApiGatewayManaged": True}], f"managed routes {got_routes!r}"

    def integration_view():
        items = paginate(agw, "get_integrations", "Items", ApiId=physical)
        return [{k: i.get(k) for k in ("ApiGatewayManaged", "IntegrationType", "IntegrationUri",
                                       "PayloadFormatVersion", "TimeoutInMillis", "Description")}
                for i in items]

    want_integration = {"ApiGatewayManaged": True, "IntegrationType": "AWS_PROXY",
                        "IntegrationUri": out["FunctionArn"], "PayloadFormatVersion": "1.0",
                        "TimeoutInMillis": 9000, "Description": integration_text}
    got_integration = integration_view()
    assert got_integration == [want_integration], (
        f"managed integrations {got_integration!r}, expected [{want_integration!r}]"
    )

    # The data plane: the function sees the payload format and stage variables the overrides set.
    url = ctx.stage_url(out["ApiEndpoint"], "$default") + "/echo"
    want_event = {"tag": echo_tag, "version": "1.0", "stageVariables": _STAGE_VARS}
    seen = until(lambda: _echo(url, ctx.http_verify), lambda v: v == want_event, timeout_s=150.0)
    assert seen == want_event, f"the stage served {seen!r}, expected {want_event!r}"

    # Dropping IntegrationOverrides resets the integration's timeout and description in place but
    # not its payload format; the new stage variables show the updated stage is the one serving.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_template(api_name, fn_name, echo_tag, stage_text, None,
                                           _STAGE_VARS_AFTER))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    restored = until(integration_view, lambda v: len(v) == 1 and v[0]["Description"] is None)
    want_restored = dict(want_integration, TimeoutInMillis=30000, Description=None)
    assert restored == [want_restored], (
        f"after dropping IntegrationOverrides the integrations read {restored!r}"
    )
    seen = until(lambda: _echo(url, ctx.http_verify),
                 lambda v: v is not None and v.get("stageVariables") == _STAGE_VARS_AFTER,
                 timeout_s=150.0)
    want_after = {"tag": echo_tag, "version": "1.0", "stageVariables": _STAGE_VARS_AFTER}
    assert seen == want_after, f"after the update the stage served {seen!r}, expected {want_after!r}"
    assert _apis_named(agw, api_name) == [api_id], "the update replaced the API"

    delete_stack(cf, stack_id)
    until_raises(lambda: agw.get_api(ApiId=physical))
    try:
        leftover = agw.get_api(ApiId=physical)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), masked(err.get("Message", ""), ctx.account, api_id))
    else:
        raise AssertionError(f"GetApi still answers after the stack delete: {leftover!r}")
    want = ("NotFoundException", "Invalid API identifier specified <account>:<name>")
    assert got == want, f"GetApi after the stack delete raised {got!r}, expected {want!r}"
    assert _apis_named(agw, api_name) == [], "GetApis still lists the API after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
