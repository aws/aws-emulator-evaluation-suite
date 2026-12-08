"""deploy-apigatewayv2-managed-overrides-zero-throttle-sheds-every-request."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-managed-overrides-zero-throttle-sheds-every-request"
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

_BACKEND_SOURCE = """\
import os


def handler(event, context):
    return {"statusCode": 200, "headers": {"Content-Type": "text/plain"},
            "body": os.environ["BACKEND_MARK"]}
"""

_SHED = (429, '{"message":"Too Many Requests"}')


def _template(api_name, fn_name, mark, burst, rate):
    """A quick-create HTTP API on a marker function; the overrides set the stage's default limits."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "BackendRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow",
                                   "Principal": {"Service": "lambda.amazonaws.com"},
                                   "Action": "sts:AssumeRole"}],
                },
            }},
            "Backend": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name,
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Timeout": 10,
                "Role": {"Fn::GetAtt": ["BackendRole", "Arn"]},
                "Environment": {"Variables": {"BACKEND_MARK": mark}},
                "Code": {"ZipFile": _BACKEND_SOURCE},
            }},
            "FrontApi": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": api_name,
                "ProtocolType": "HTTP",
                "Target": {"Fn::GetAtt": ["Backend", "Arn"]},
            }},
            "BackendInvoke": {"Type": "AWS::Lambda::Permission", "Properties": {
                "Action": "lambda:InvokeFunction",
                "FunctionName": {"Ref": "Backend"},
                "Principal": "apigateway.amazonaws.com",
                "SourceArn": {"Fn::Sub": "arn:${AWS::Partition}:execute-api:${AWS::Region}:"
                                         "${AWS::AccountId}:${FrontApi}/*"},
            }},
            "Limits": {"Type": "AWS::ApiGatewayV2::ApiGatewayManagedOverrides", "Properties": {
                "ApiId": {"Ref": "FrontApi"},
                "Stage": {"DefaultRouteSettings": {
                    "DetailedMetricsEnabled": False,
                    "ThrottlingBurstLimit": burst,
                    "ThrottlingRateLimit": rate,
                }},
            }},
        },
        "Outputs": {
            "ApiRef": {"Value": {"Ref": "FrontApi"}},
            "ApiEndpoint": {"Value": {"Fn::GetAtt": ["FrontApi", "ApiEndpoint"]}},
            "LimitsId": {"Value": {"Fn::GetAtt": ["Limits", "Id"]}},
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


def _ssl_for(verify):
    """The SSL context ctx.http_verify asks for: verified, unverified, or a given CA bundle."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _fetch(url, verify):
    """``(status, body)`` of one GET; a 4xx or 5xx answer is returned, never raised."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=20,
                                    context=_ssl_for(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _deployed(ctx, cf, label, burst, rate):
    """Create one stack of the pair; return the names the check later reads it by."""
    names = {
        "stack": ctx.unique_name(f"sim2real-xsvc-mozt-{label}-"),
        "api": ctx.unique_name(f"sim2real-xsvc-mozt-{label}-api-"),
        "fn": ctx.unique_name(f"sim2real-xsvc-mozt-{label}-fn-"),
        "mark": ctx.unique_name(f"sim2real-mark-{label}-"),
    }
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda fn=names["fn"]: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    names["stack_id"] = create_stack(
        ctx, cf, names["stack"], _template(names["api"], names["fn"], names["mark"], burst, rate),
        Capabilities=["CAPABILITY_IAM"],
    )
    return names


def _read_limits(cf, agw, names, burst, rate):
    """The overrides' physical id is the API id; its stage carries exactly the declared limits."""
    stack_id = names["stack_id"]
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"{names['stack']} ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Limits"
    )["StackResourceDetail"]["PhysicalResourceId"]
    listed = until(lambda: [a["ApiId"] for a in paginate(agw, "get_apis", "Items")
                            if a["Name"] == names["api"]], bool)
    assert listed == [out["ApiRef"]] and (physical, out["LimitsId"]) == (listed[0], listed[0]), (
        f"GetApis by name {listed!r}; Ref {out['ApiRef']!r}, overrides physical id "
        f"{physical!r}, GetAtt Id {out['LimitsId']!r}"
    )
    settings = agw.get_stage(ApiId=physical, StageName="$default").get("DefaultRouteSettings")
    want = {"DetailedMetricsEnabled": False, "ThrottlingBurstLimit": burst,
            "ThrottlingRateLimit": rate}
    assert settings == want, f"{names['stack']} $default DefaultRouteSettings {settings!r}"
    return physical, out["ApiEndpoint"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Managed overrides setting the quick-create stage's default limits to zero shed every request.

    The stage answers 429 while a twin stack with nonzero limits serves its function's answer;
    deleting the throttled stack removes its API.
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")

    open_pair = _deployed(ctx, cf, "open", 20, 10.0)
    shut_pair = _deployed(ctx, cf, "shut", 0, 0.0)
    _, open_endpoint = _read_limits(cf, agw, open_pair, 20, 10.0)
    shut_api, shut_endpoint = _read_limits(cf, agw, shut_pair, 0, 0.0)

    open_url = ctx.stage_url(open_endpoint, "$default") + "/front-door"
    shut_url = ctx.stage_url(shut_endpoint, "$default") + "/front-door"

    # The twin is the barrier: once it serves its function, the throttled stack's stage is as live.
    served = until(lambda: _fetch(open_url, ctx.http_verify),
                   lambda r: r == (200, open_pair["mark"]), timeout_s=150.0)
    assert served == (200, open_pair["mark"]), f"the nonzero-limit stage answered {served!r}"
    first = until(lambda: _fetch(shut_url, ctx.http_verify), lambda r: r[0] == 429,
                  timeout_s=90.0)
    assert first == _SHED, f"the zero-limit stage answered {first!r}, expected {_SHED!r}"

    answers = []
    for _ in range(4):
        answers.append(("shut", _fetch(shut_url, ctx.http_verify)))
        answers.append(("open", _fetch(open_url, ctx.http_verify)))
    want = [("shut", _SHED), ("open", (200, open_pair["mark"]))] * 4
    assert answers == want, (
        f"interleaved answers {answers!r}; the zero-limit stage must answer 429 to each request "
        f"while the twin serves every one"
    )

    delete_stack(cf, shut_pair["stack_id"])
    until_raises(lambda: agw.get_api(ApiId=shut_api))
    try:
        leftover = agw.get_api(ApiId=shut_api)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), masked(err.get("Message", ""), ctx.account, shut_api))
    else:
        raise AssertionError(f"GetApi still answers after the stack delete: {leftover!r}")
    gone = ("NotFoundException", "Invalid API identifier specified <account>:<name>")
    assert got == gone, f"GetApi after the stack delete raised {got!r}, expected {gone!r}"
    delete_stack(cf, open_pair["stack_id"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
