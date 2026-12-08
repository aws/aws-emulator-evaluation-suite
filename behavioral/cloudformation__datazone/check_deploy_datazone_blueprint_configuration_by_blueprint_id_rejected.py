"""deploy-datazone-blueprint-configuration-by-blueprint-id-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-datazone-blueprint-configuration-by-blueprint-id-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "datazone"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` on every page of ``op``; a key the output lacks fails, not []."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId; raise unless DELETE_COMPLETE, naming each failed resource."""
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
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a name never accepted is a no-op."""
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
    """CreateStack tagged with its unique run name, which propagates to taggable resources.

    The delete is registered before the call, so a stack AWS accepted is deleted even if it raises.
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


_BLUEPRINT = "CustomAwsService"


def _service_role(account_ref):
    """An IAM role only DataZone, acting for this account, may assume; it holds no permissions."""
    return {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"StringEquals": {"aws:SourceAccount": account_ref}},
        }],
    }}}


def _stack_body(domain_name=None, blueprint_identifier=None):
    """A domain and its execution role; with an identifier also a blueprint enablement."""
    resources = {"DomainExecRole": _service_role({"Ref": "AWS::AccountId"})}
    outputs = {}
    if domain_name is not None:
        resources["Domain"] = {"Type": "AWS::DataZone::Domain", "Properties": {
            "Name": domain_name,
            "Description": "domain whose blueprint identifier is graded",
            "DomainExecutionRole": {"Fn::GetAtt": ["DomainExecRole", "Arn"]},
            "SingleSignOn": {"Type": "DISABLED"},
        }}
        outputs["DomainRef"] = {"Value": {"Ref": "Domain"}}
    if blueprint_identifier is not None:
        resources["Enablement"] = {
            "Type": "AWS::DataZone::EnvironmentBlueprintConfiguration",
            "Properties": {
                "DomainIdentifier": {"Ref": "Domain"},
                "EnvironmentBlueprintIdentifier": blueprint_identifier,
                "EnabledRegions": [{"Ref": "AWS::Region"}],
            },
        }
        outputs["EnablementRef"] = {"Value": {"Ref": "Enablement"}}
        outputs["EnablementBlueprintId"] = {
            "Value": {"Fn::GetAtt": ["Enablement", "EnvironmentBlueprintId"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


_ROLE_LAG = re.compile(r"^Unable to assume role '[^']+'")


def _apply_update(ctx, cf, stack_id, body, attempts=3):
    """UpdateStack to ``body`` until UPDATE_COMPLETE; only a refusal to assume a new role retries.

    DataZone refuses a role IAM has not yet propagated; the rolled-back stack is updated again.
    """
    for attempt in range(1, attempts + 1):
        cf.update_stack(StackName=stack_id, TemplateBody=body, Capabilities=["CAPABILITY_IAM"])
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        if status == "UPDATE_COMPLETE":
            return
        events = stack_events(cf, stack_id)
        begun = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                 and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
        reasons = [handler_reason(e.get("ResourceStatusReason"), ctx.account)
                   for e in events[begun[-1] if begun else 0:]
                   if e["ResourceStatus"] in ("CREATE_FAILED", "UPDATE_FAILED")
                   and e.get("PhysicalResourceId") != stack_id
                   and "Resource creation cancelled" not in (e.get("ResourceStatusReason") or "")]
        lag = bool(reasons) and all(_ROLE_LAG.match(m) for m, _ in reasons)
        assert status == "UPDATE_ROLLBACK_COMPLETE" and lag and attempt < attempts, (
            f"update ended {status!r} on attempt {attempt}: {reasons!r}"
        )
        time.sleep(2 * attempt)  # IAM propagation exposes no condition to poll
    raise AssertionError("unreachable")


def _enabled_ids(dz, domain_id):
    return [c["environmentBlueprintId"] for c in paginate(
        dz, "list_environment_blueprint_configurations", "items", domainIdentifier=domain_id)]


_BY_ID_REFUSED = ("Managed Environment Blueprint with <id> doesn't exist.", "InvalidRequest")


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation blueprint enablement naming a managed blueprint by its id is refused.

    The update rolls back and nothing is enabled; the same template naming the blueprint by name
    enables exactly that blueprint id in the domain's region.
    """
    cf = ctx.client("cloudformation")
    dz = ctx.client("datazone")
    stack = ctx.unique_name()

    stack_id = create_stack(ctx, cf, stack, _stack_body(), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"role stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    _apply_update(ctx, cf, stack_id, _stack_body(stack))
    domain_id = stack_outputs(cf, stack_id)["DomainRef"]
    found = [b["id"] for b in paginate(dz, "list_environment_blueprints", "items",
                                       domainIdentifier=domain_id, managed=True,
                                       name=_BLUEPRINT)]
    assert len(found) == 1, f"managed {_BLUEPRINT} blueprints in the domain: {found!r}"
    blueprint_id = found[0]
    assert _enabled_ids(dz, domain_id) == [], "a fresh domain already enables a blueprint"

    # The one broken thing: the identifier is the listed blueprint id instead of its name.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_stack_body(stack, blueprint_id))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"enable-by-id update ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Enablement")
    got = handler_reason(reason.replace(blueprint_id, "<id>"), ctx.account, stack, domain_id)
    assert got == _BY_ID_REFUSED, f"handler reason {got!r}, expected {_BY_ID_REFUSED!r}"
    enabled = _enabled_ids(dz, domain_id)
    assert enabled == [], f"the refused enablement left configurations {enabled!r}"

    # Control: the same template naming the blueprint enables that very id.
    _apply_update(ctx, cf, stack_id, _stack_body(stack, _BLUEPRINT))
    out = stack_outputs(cf, stack_id)
    enabled = until(lambda: _enabled_ids(dz, domain_id), bool)
    assert enabled == [blueprint_id], f"enabled blueprints {enabled!r}, listed {blueprint_id!r}"
    assert out["EnablementBlueprintId"] == blueprint_id, f"GetAtt {out['EnablementBlueprintId']!r}"
    assert out["EnablementRef"] == f"{domain_id}|{blueprint_id}", f"Ref {out['EnablementRef']!r}"
    cfg = dz.get_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id)
    assert cfg["enabledRegions"] == [ctx.region], f"enabled regions {cfg['enabledRegions']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
