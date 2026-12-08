"""deploy-datazone-environment-actions-non-console-uri-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-datazone-environment-actions-non-console-uri-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "datazone"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline in seconds
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_CONSOLE_LINK = "https://console.aws.amazon.com/athena/home"
_CONSOLE_LINK_SECOND = "https://console.aws.amazon.com/s3/home"
_FOREIGN_LINK = "https://reports.example.com/athena/home"
_URI_REFUSED = (
    "Invalid Environment Action URL is passed. Pass AWS Console URL "
    "(Service: DataZone, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _service_role(trusted):
    """A role only ``trusted`` may assume, for this account, carrying no policy."""
    return {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": trusted},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
        }],
    }}}


def _document(domain_name, project_name, env_spec=None, links=()):
    """The stack: a v1 domain and project, plus an environment ``(name, blueprint)`` with ``links``.

    Each link is ``(logical id, action name, uri)``.
    """
    dz_id = {"Fn::GetAtt": ["Domain", "Id"]}
    res = {
        "ExecutionRole": _service_role("datazone.amazonaws.com"),
        "CustomEnvRole": _service_role("datazone.amazonaws.com"),
        "Domain": {"Type": "AWS::DataZone::Domain", "Properties": {
            "Name": domain_name, "SingleSignOn": {"Type": "DISABLED"},
            "DomainExecutionRole": {"Fn::GetAtt": ["ExecutionRole", "Arn"]},
        }},
        "Project": {"Type": "AWS::DataZone::Project", "Properties": {
            "DomainIdentifier": dz_id, "Name": project_name,
        }},
    }
    outs = {"Domain": {"Value": dz_id}}
    if env_spec is not None:
        env_name, blueprint = env_spec
        res["CustomEnv"] = {"Type": "AWS::DataZone::Environment", "Properties": {
            "DomainIdentifier": dz_id,
            "ProjectIdentifier": {"Fn::GetAtt": ["Project", "Id"]},
            "Name": env_name,
            "EnvironmentBlueprintIdentifier": blueprint,
            "EnvironmentAccountIdentifier": {"Ref": "AWS::AccountId"},
            "EnvironmentAccountRegion": {"Ref": "AWS::Region"},
            "EnvironmentRoleArn": {"Fn::GetAtt": ["CustomEnvRole", "Arn"]},
        }}
        outs["Env"] = {"Value": {"Fn::GetAtt": ["CustomEnv", "Id"]}}
    for logical, action_name, uri in links:
        res[logical] = {"Type": "AWS::DataZone::EnvironmentActions", "Properties": {
            "DomainIdentifier": dz_id,
            "EnvironmentIdentifier": {"Fn::GetAtt": ["CustomEnv", "Id"]},
            "Name": action_name,
            "Parameters": {"Uri": uri},
        }}
        outs[logical] = {"Value": {"Fn::GetAtt": [logical, "Id"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res,
                       "Outputs": outs})


def _stack_with_domain(ctx, cf, project_name, attempts=3):
    """``(stack id, domain name)`` of a created base stack. A fresh execution role DataZone cannot
    assume yet is the one failure retried, each time in a new stack."""
    for n in range(1, attempts + 1):
        name = ctx.unique_name("sim2real-dzlinkuri-")
        sid = create_stack(ctx, cf, name, _document(name, project_name),
                           Capabilities=["CAPABILITY_IAM"])
        if wait_stack(cf, sid) == "CREATE_COMPLETE":
            return sid, name
        rows = [e.get("ResourceStatusReason", "") for e in stack_events(cf, sid)
                if e["ResourceStatus"] == "CREATE_FAILED" and e["LogicalResourceId"] == "Domain"]
        assumable = rows and "Unable to assume role" in rows[0]
        assert assumable and n < attempts, f"base stack {name!r} failed: {rows!r}"
        delete_stack(cf, sid)
    raise AssertionError("unreachable")


def _apply(cf, sid, document):
    """UpdateStack and return the terminal status."""
    cf.update_stack(StackName=sid, TemplateBody=document, Capabilities=["CAPABILITY_IAM"])
    return wait_stack(cf, sid)


def _action_names(dz, domain_id, env_id):
    return sorted((a["name"], a["id"]) for a in paginate(
        dz, "list_environment_actions", "items",
        domainIdentifier=domain_id, environmentIdentifier=env_id))


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DataZone environment action whose Uri is not an AWS console URL is refused.

    The handler's refusal rolls the update back with no new action and the existing one intact,
    and the identical update with a console Uri then adds the action.
    """
    cf = ctx.client("cloudformation")
    dz = ctx.client("datazone")
    project_name = ctx.unique_name("sim2real-dzlinkuri-proj-")
    env_name = ctx.unique_name("sim2real-dzlinkuri-env-")
    kept_name = ctx.unique_name("sim2real-kept-")
    added_name = ctx.unique_name("sim2real-added-")

    sid, domain_name = _stack_with_domain(ctx, cf, project_name)
    domain_id = stack_outputs(cf, sid)["Domain"]
    blueprints = [b["id"] for b in paginate(dz, "list_environment_blueprints", "items",
                                            domainIdentifier=domain_id, managed=True)
                  if b["name"] == "CustomAwsService"]
    assert len(blueprints) == 1, f"CustomAwsService blueprints listed: {blueprints!r}"
    blueprint = blueprints[0]
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint,
        enabledRegions=[ctx.region])
    enabled = [True]

    def _disable_blueprint(stack=sid, domain=domain_id, bp=blueprint):
        """Remove the environment while the stack still holds it, then the blueprint setting."""
        if not enabled[0]:
            return
        held = [r["LogicalResourceId"] for r in cf.describe_stack_resources(
            StackName=stack)["StackResources"] if r["LogicalResourceId"] == "CustomEnv"]
        if held:
            status = _apply(cf, stack, _document(domain_name, project_name))
            assert status == "UPDATE_COMPLETE", f"environment removal ended {status!r}"
        dz.delete_environment_blueprint_configuration(
            domainIdentifier=domain, environmentBlueprintIdentifier=bp)
        enabled[0] = False

    ctx.on_cleanup(_disable_blueprint)

    env_spec = (env_name, blueprint)
    kept = ("KeptLink", kept_name, _CONSOLE_LINK)
    status = _apply(cf, sid, _document(domain_name, project_name, env_spec, [kept]))
    assert status == "UPDATE_COMPLETE", (
        f"the control update ended {status!r}: {decisive_rows(stack_events(cf, sid))[-6:]!r}"
    )
    out = stack_outputs(cf, sid)
    env_id, kept_id = out["Env"], out["KeptLink"]
    listed = until(lambda: _action_names(dz, domain_id, env_id), bool)
    assert listed == [(kept_name, kept_id)], f"control actions listed {listed!r}"

    # Break exactly one thing: the new action's Uri is not a console URL.
    bad = ("AddedLink", added_name, _FOREIGN_LINK)
    status = _apply(cf, sid, _document(domain_name, project_name, env_spec, [kept, bad]))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"the foreign-Uri update ended {status!r}"
    rows = validation_rows(cf, sid)
    assert rows == [], f"refused by early validation rather than by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, sid), "AddedLink"), ctx.account)
    assert got == _URI_REFUSED, f"AddedLink refused with {got!r}, expected {_URI_REFUSED!r}"
    listed = _action_names(dz, domain_id, env_id)
    assert listed == [(kept_name, kept_id)], f"after the refusal the actions are {listed!r}"
    kept_view = dz.get_environment_action(domainIdentifier=domain_id,
                                          environmentIdentifier=env_id, identifier=kept_id)
    assert kept_view["parameters"] == {"awsConsoleLink": {"uri": _CONSOLE_LINK}}, (
        f"the kept action reads {kept_view['parameters']!r} after the rollback"
    )

    # Restore: the same update with a console Uri adds the action.
    fixed = ("AddedLink", added_name, _CONSOLE_LINK_SECOND)
    status = _apply(cf, sid, _document(domain_name, project_name, env_spec, [kept, fixed]))
    assert status == "UPDATE_COMPLETE", (
        f"the console-Uri update ended {status!r}: {decisive_rows(stack_events(cf, sid))[-6:]!r}"
    )
    added_id = stack_outputs(cf, sid)["AddedLink"]
    listed = until(lambda: _action_names(dz, domain_id, env_id), lambda xs: len(xs) == 2)
    assert listed == sorted([(kept_name, kept_id), (added_name, added_id)]), (
        f"after the console-Uri update the actions are {listed!r}"
    )
    added_view = dz.get_environment_action(domainIdentifier=domain_id,
                                           environmentIdentifier=env_id, identifier=added_id)
    assert added_view["parameters"] == {"awsConsoleLink": {"uri": _CONSOLE_LINK_SECOND}}, (
        f"the added action reads {added_view['parameters']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
