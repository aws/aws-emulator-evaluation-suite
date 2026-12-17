"""deploy-cfn-deployment-getatt-deployment-id-is-the-stage-served-deployment."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-deployment-getatt-deployment-id-is-the-stage-served-deployment"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

# CloudFormation helpers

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

    Grade the error afterwards with _refusal; a success past the deadline fails.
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
    """CreateStack with a tag naming the stack; the delete is registered before the call."""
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


def _refusal(fn, undo=None):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success fails.

    On that success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# The template and the check

_STAGE = "live"
_API_ID = re.compile(r"[a-z0-9]{10}")
_DEPLOYMENT_ID = re.compile(r"[a-z0-9]{6}")
_GONE_API = re.compile(r"Invalid API identifier specified \d{12}:[a-z0-9]{10}")


def _template(api_name, note, marker):
    """A REST API whose IAM-authorized GET / answers a mock body, deployed to one stage."""
    body = json.dumps({"marker": marker})
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {"Type": "AWS::ApiGateway::RestApi", "Properties": {
                "Name": api_name, "EndpointConfiguration": {"Types": ["REGIONAL"]}}},
            "RootGet": {"Type": "AWS::ApiGateway::Method", "Properties": {
                "RestApiId": {"Ref": "Api"},
                "ResourceId": {"Fn::GetAtt": ["Api", "RootResourceId"]},
                "HttpMethod": "GET",
                "AuthorizationType": "AWS_IAM",
                "Integration": {
                    "Type": "MOCK",
                    "RequestTemplates": {"application/json": '{"statusCode": 200}'},
                    "IntegrationResponses": [{
                        "StatusCode": "200",
                        "ResponseTemplates": {"application/json": body},
                    }],
                },
                "MethodResponses": [{"StatusCode": "200"}],
            }},
            "Release": {"Type": "AWS::ApiGateway::Deployment", "DependsOn": "RootGet",
                        "Properties": {"RestApiId": {"Ref": "Api"}, "Description": note,
                                       "StageName": _STAGE}},
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Api"}},
            "ReleaseRef": {"Value": {"Ref": "Release"}},
            "ReleaseAttr": {"Value": {"Fn::GetAtt": ["Release", "DeploymentId"]}},
        },
    })


def _signed_get(ctx, url):
    """GET ``url`` SigV4-signed for execute-api with the run's own keys; (status, body text)."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carried no key pair to sign with"
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=20,
                        verify=ctx.http_verify)
    return resp.status_code, resp.text


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Fn::GetAtt DeploymentId of a stack's Deployment is the id API Gateway minted: GetDeployments
    lists it, the stage points at it, and a signed GET on that stage serves its mock body.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-deployment.html
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-depid-")
    api_name = ctx.unique_name("sim2real-xsvc-depid-api-")
    note = ctx.unique_name("release-note-")
    marker = ctx.unique_name("served-")

    stack_id = create_stack(ctx, cf, stack, _template(api_name, note, marker))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    api_id, attr = out["ApiId"], out["ReleaseAttr"]
    assert _API_ID.fullmatch(api_id), f"REST API id is not {_API_ID.pattern}: {len(api_id)}"
    assert _DEPLOYMENT_ID.fullmatch(attr), (
        f"GetAtt DeploymentId is not {_DEPLOYMENT_ID.pattern}: {len(attr)} chars"
    )
    assert attr == out["ReleaseRef"], (
        f"GetAtt DeploymentId ({len(attr)} chars) differs from Ref ({len(out['ReleaseRef'])} chars)"
    )
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Release"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == attr, "the Deployment's physical id is not its GetAtt DeploymentId"

    # The minted id against an independent list of the stack's own API, polled until it settles.
    listed = until(lambda: paginate(agw, "get_deployments", "items", restApiId=api_id),
                   lambda items: bool(items))
    rows = [(d["id"] == attr, d.get("description")) for d in listed]
    assert rows == [(True, note)], f"GetDeployments rows (is GetAtt id, description) {rows!r}"
    stage = agw.get_stage(restApiId=api_id, stageName=_STAGE)
    assert stage["deploymentId"] == attr, "the stage points at a deployment other than GetAtt's"

    # The deployment is the one the stage serves: a signed GET returns the templated mock body.
    url = ctx.api_url(api_id, _STAGE) + "/"
    code, text = until(lambda: _signed_get(ctx, url), lambda r: r[0] == 200, timeout_s=120)
    assert json.loads(text) == {"marker": marker}, f"stage served {code} {text[:300]!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: agw.get_rest_api(restApiId=api_id))
    got = _refusal(lambda: agw.get_rest_api(restApiId=api_id))
    assert got[0] == "NotFoundException", f"GetRestApi after the stack delete answered {got[0]!r}"
    assert _GONE_API.fullmatch(got[1] or ""), (
        f"GetRestApi after the stack delete said {len(got[1] or '')} chars, not the account:id form"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
