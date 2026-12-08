"""deploy-rule-groups-namespace-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlencode

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rule-groups-namespace-round-trip-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["amp", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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

_STACK_TIMEOUT_S = 600.0  # a workspace and its ruler come up within minutes, not seconds
_NAMESPACE_ABSENT = ("ResourceNotFoundException", "Rule groups namespace not found.")
_WORKSPACE_ABSENT = ("ResourceNotFoundException", "Workspace not found")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _rules_yaml(group, record, expr):
    """A one-group rules file holding a single recording rule with one static label."""
    return (
        "groups:\n"
        f"  - name: {group}\n"
        "    rules:\n"
        f"      - record: {record}\n"
        f"        expr: {expr}\n"
        "        labels:\n"
        "          origin: stack\n"
    )


def _template(alias, ns_name, data, with_namespace=True):
    resources = {"Workspace": {"Type": "AWS::APS::Workspace", "Properties": {
        "Alias": alias,
    }}}
    outputs = {
        "WorkspaceId": {"Value": {"Fn::GetAtt": ["Workspace", "WorkspaceId"]}},
        "WorkspaceArn": {"Value": {"Fn::GetAtt": ["Workspace", "Arn"]}},
        "PrometheusEndpoint": {"Value": {"Fn::GetAtt": ["Workspace", "PrometheusEndpoint"]}},
    }
    if with_namespace:
        resources["Rules"] = {"Type": "AWS::APS::RuleGroupsNamespace", "Properties": {
            "Workspace": {"Fn::GetAtt": ["Workspace", "Arn"]},
            "Name": ns_name,
            "Data": data,
            "Tags": [{"Key": "rules-owner", "Value": ns_name}],
        }}
        outputs["RulesRef"] = {"Value": {"Ref": "Rules"}}
        outputs["RulesArn"] = {"Value": {"Fn::GetAtt": ["Rules", "Arn"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _listed_namespaces(amp, workspace_id, ns_name):
    rows = paginate(amp, "list_rule_groups_namespaces", "ruleGroupsNamespaces",
                    workspaceId=workspace_id, name=ns_name)
    return [r["arn"] for r in rows if r["name"] == ns_name]


def _run_credentials(ctx):
    """The run's own keys, as ctx.subprocess_env() hands them to any tool it launches."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "ctx.subprocess_env() holds no access key pair to sign the rules call"
    return Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))


def _ruler_groups(ctx, amp, endpoint_url, ns_name):
    """The rule groups the workspace's Prometheus rules API reports for one namespace file."""
    url = endpoint_url.rstrip("/") + "/api/v1/rules?" + urlencode({"file[]": ns_name})
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(_run_credentials(ctx), amp.meta.service_model.signing_name,
              ctx.region).add_auth(req)
    prepared = req.prepare()
    resp = requests.get(prepared.url, headers=dict(prepared.headers), timeout=30,
                        verify=ctx.http_verify)
    assert resp.status_code == 200, f"rules API answered {resp.status_code}: {resp.text[:300]!r}"
    body = resp.json()
    assert body.get("status") == "success", f"rules API body {body!r}"
    return [
        {"name": g["name"], "file": g["file"],
         "rules": [{k: r.get(k) for k in ("name", "query", "type", "labels")}
                   for r in g["rules"]]}
        for g in body["data"]["groups"]
    ]


def _expected_group(group, ns_name, record, expr):
    return [{"name": group, "file": ns_name, "rules": [
        {"name": record, "query": expr, "type": "recording", "labels": {"origin": "stack"}},
    ]}]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation",
      "concern:data-plane", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A stack's AMP rule groups namespace reads back through AMP and loads into the workspace ruler.

    Its Data updates in place, dropping it from the stack removes it while the workspace answers,
    and deleting the stack removes the workspace.
    """
    cf = ctx.client("cloudformation")
    amp = ctx.client("amp")
    stack = ctx.unique_name("sim2real-cfnamp-rgn-")
    alias = ctx.unique_name("sim2real-cfnamp-ws-")
    ns_name = ctx.unique_name("sim2real-rules-")
    group = "sim2real-stack-group"
    first = ("sim2real:up_total", "sum(up)")
    second = ("sim2real:up_count", "count(up)")
    data_one = _rules_yaml(group, *first)
    data_two = _rules_yaml(group, *second)

    stack_id = create_stack(ctx, cf, stack, _template(alias, ns_name, data_one))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    stack_match = re.fullmatch(
        rf"arn:(aws[a-z-]*):cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"stack/{re.escape(stack)}/{_UUID}", stack_id)
    assert stack_match, f"CreateStack StackId has an unexpected shape: {stack_id!r}"
    partition = stack_match[1]
    out = stack_outputs(cf, stack_id)
    workspace_id = out["WorkspaceId"]
    assert re.fullmatch(rf"ws-{_UUID}", workspace_id), (
        f"GetAtt WorkspaceId is not ws-<uuid>: {workspace_id!r}"
    )
    ns_arn = (f"arn:{partition}:aps:{ctx.region}:{ctx.account}:"
              f"rulegroupsnamespace/{workspace_id}/{ns_name}")

    # Ref and GetAtt Arn against an independent, paginated list filtered by the declared name.
    listed = until(lambda: _listed_namespaces(amp, workspace_id, ns_name), bool)
    assert listed == [ns_arn], f"ListRuleGroupsNamespaces gave {listed!r}, expected {ns_arn!r}"
    assert (out["RulesRef"], out["RulesArn"]) == (ns_arn, ns_arn), (
        f"Ref {out['RulesRef']!r} and GetAtt Arn {out['RulesArn']!r}, expected {ns_arn!r}"
    )

    desc = amp.describe_rule_groups_namespace(
        workspaceId=workspace_id, name=ns_name)["ruleGroupsNamespace"]
    got = {k: desc.get(k) for k in ("arn", "name", "data", "tags")}
    got["status"] = desc["status"]["statusCode"]
    # The template tag, the propagated stack tag and CloudFormation's three system tags.
    want = {"arn": ns_arn, "name": ns_name, "status": "ACTIVE", "data": data_one.encode(),
            "tags": {"sim2real": stack, "rules-owner": ns_name,
                     "aws:cloudformation:stack-name": stack,
                     "aws:cloudformation:stack-id": stack_id,
                     "aws:cloudformation:logical-id": "Rules"}}
    assert got == want, f"DescribeRuleGroupsNamespace read {got!r}, expected {want!r}"

    workspace = amp.describe_workspace(workspaceId=workspace_id)["workspace"]
    assert (workspace["alias"], workspace["arn"], workspace["status"]["statusCode"]) == (
        alias, out["WorkspaceArn"], "ACTIVE"), f"workspace reads {workspace!r}"
    assert out["PrometheusEndpoint"] == workspace["prometheusEndpoint"], (
        f"GetAtt PrometheusEndpoint {out['PrometheusEndpoint']!r} != "
        f"{workspace['prometheusEndpoint']!r}"
    )
    endpoint_url = ctx.endpoint_url(workspace["prometheusEndpoint"])

    # The rules file is in use: the workspace ruler serves its group under the namespace's name.
    want_one = _expected_group(group, ns_name, *first)
    groups = until(lambda: _ruler_groups(ctx, amp, endpoint_url, ns_name),
                   lambda g: g == want_one, timeout_s=300.0)
    assert groups == want_one, f"rules API groups {groups!r}"

    # Data is updatable without interruption: same namespace (createdAt), new rules file.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(alias, ns_name, data_two))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "UPDATE_COMPLETE", f"Data update ended {status!r}"
    after = amp.describe_rule_groups_namespace(
        workspaceId=workspace_id, name=ns_name)["ruleGroupsNamespace"]
    got = {k: after.get(k) for k in ("arn", "data", "createdAt")}
    got["status"] = after["status"]["statusCode"]
    want = {"arn": ns_arn, "status": "ACTIVE", "data": data_two.encode(),
            "createdAt": desc["createdAt"]}
    assert got == want, f"after the Data update the namespace reads {got!r}, expected {want!r}"
    want_two = _expected_group(group, ns_name, *second)
    groups = until(lambda: _ruler_groups(ctx, amp, endpoint_url, ns_name),
                   lambda g: g == want_two, timeout_s=300.0)
    assert groups == want_two, f"rules API groups after the update {groups!r}"

    # Child before parent: an update dropping the namespace removes it; the workspace still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(alias, ns_name, data_two, with_namespace=False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "UPDATE_COMPLETE", f"namespace-removing update ended {status!r}"
    until_raises(lambda: amp.describe_rule_groups_namespace(
        workspaceId=workspace_id, name=ns_name))
    expect_error(lambda: amp.describe_rule_groups_namespace(
        workspaceId=workspace_id, name=ns_name), *_NAMESPACE_ABSENT)
    remaining = paginate(amp, "list_rule_groups_namespaces", "ruleGroupsNamespaces",
                         workspaceId=workspace_id)
    assert remaining == [], f"namespaces left in the workspace: {remaining!r}"
    groups = until(lambda: _ruler_groups(ctx, amp, endpoint_url, ns_name),
                   lambda g: g == [], timeout_s=300.0)
    assert groups == [], f"rules API still serves {groups!r}"
    status_code = amp.describe_workspace(
        workspaceId=workspace_id)["workspace"]["status"]["statusCode"]
    assert status_code == "ACTIVE", f"workspace after the update {status_code!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: amp.describe_workspace(workspaceId=workspace_id), timeout_s=300.0)
    expect_error(lambda: amp.describe_workspace(workspaceId=workspace_id), *_WORKSPACE_ABSENT)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
