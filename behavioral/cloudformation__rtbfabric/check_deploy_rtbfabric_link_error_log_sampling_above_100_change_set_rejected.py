"""deploy-rtbfabric-link-error-log-sampling-above-100-change-set-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rtbfabric-link-error-log-sampling-above-100-change-set-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "rtbfabric"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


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


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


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

_REASON = (
    "Validation failed with 1 error(s). The following validation(s) failed: "
    "[AWS::EarlyValidation::PropertyValidation]. Call DescribeEvents for details."
)
_SAMPLING_PATH = "LinkLogSettings/ApplicationLogs/LinkApplicationLogSampling/ErrorLog"
_ROWS = [(
    "Link", "PROPERTY_VALIDATION", "FAILED", "FAIL",
    f"#/{_SAMPLING_PATH}: 101 is not less or equal to 100.0",
    f"/Resources/Link/Properties/{_SAMPLING_PATH}",
)]


def _link_template(requester, responder, error_log):
    """One AWS::RTBFabric::Link whose application-log ErrorLog sampling is ``error_log`` percent."""
    sampling = {"ErrorLog": error_log, "FilterLog": 0}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Link": {"Type": "AWS::RTBFabric::Link", "Properties": {
            "GatewayId": requester,
            "PeerGatewayId": responder,
            "LinkLogSettings": {"ApplicationLogs": {"LinkApplicationLogSampling": sampling}},
        }}},
    })


def _plan(ctx, cf, name, template):
    """A CREATE change set for a new stack ``name``, read once it leaves *_PENDING/IN_PROGRESS."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    resp = cf.create_change_set(
        StackName=name, ChangeSetName="sim2real-plan", ChangeSetType="CREATE",
        TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}],
    )
    created["StackId"] = resp["StackId"]
    change_set = until(lambda: cf.describe_change_set(ChangeSetName=resp["Id"]),
                       lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), 300.0)
    return resp["StackId"], change_set


def _refusals(cf, change_set_id):
    """Sorted validation rows CloudFormation's DescribeEvents reports for the change set."""
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", ChangeSetName=change_set_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def _refusal(fn):
    """``(Code, Message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change set whose RTB Fabric link samples 101 percent of error logs fails validation.

    The twin at exactly 100 plans the link; the refused one names the property and cannot execute.
    """
    cf = ctx.client("cloudformation")
    requester = "rtb-gw-" + uuid.uuid4().hex[:20]
    responder = "rtb-gw-" + uuid.uuid4().hex[:20]
    good = ctx.unique_name("sim2real-cfnrtb-log-ok-")
    bad = ctx.unique_name("sim2real-cfnrtb-log-hi-")

    _, good_cs = _plan(ctx, cf, good, _link_template(requester, responder, 100))
    assert good_cs["Status"] == "CREATE_COMPLETE", (
        f"the change set at ErrorLog 100 ended {good_cs['Status']!r}: {good_cs.get('StatusReason')!r}"
    )
    planned = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"]["ResourceType"]) for c in good_cs["Changes"]]
    assert planned == [("Link", "Add", "AWS::RTBFabric::Link")], f"ErrorLog 100 plans {planned!r}"

    bad_id, bad_cs = _plan(ctx, cf, bad, _link_template(requester, responder, 101))
    assert bad_cs["Status"] == "FAILED", f"the change set at ErrorLog 101 ended {bad_cs['Status']!r}"
    reason = masked(bad_cs.get("StatusReason") or "", ctx.account, bad)
    assert reason == _REASON, f"change set reason {reason!r}, expected {_REASON!r}"
    rows = [tuple(masked(v, ctx.account, bad) if isinstance(v, str) else v for v in r)
            for r in _refusals(cf, bad_cs["ChangeSetId"])]
    assert rows == _ROWS, f"validation rows {rows!r}, expected {_ROWS!r}"
    refused = _refusal(lambda: cf.execute_change_set(ChangeSetName=bad_cs["ChangeSetId"]))
    want = ("InvalidChangeSetStatus",
            f"ChangeSet [{bad_cs['ChangeSetId']}] cannot be executed in its current status of [FAILED]")
    assert refused == want, f"executing the refused change set answered {refused!r}, expected {want!r}"
    stack = cf.describe_stacks(StackName=bad_id)["Stacks"][0]["StackStatus"]
    assert stack == "REVIEW_IN_PROGRESS", f"the refused stack reads {stack!r}"
    held = cf.describe_stack_resources(StackName=bad_id)["StackResources"]
    assert held == [], f"the refused stack holds resources {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
