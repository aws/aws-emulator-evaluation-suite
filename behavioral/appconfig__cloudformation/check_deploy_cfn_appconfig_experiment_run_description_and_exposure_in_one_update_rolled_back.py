"""deploy-cfn-appconfig-experiment-run-description-and-exposure-in-one-update-rolled-back."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-appconfig-experiment-run-description-and-exposure-in-one-update-rolled-back"
GROUP = "deploy"
SERVICES = ["appconfig", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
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


# ---- Template and run() ----

_KEY = "quick_reorder"


def _stack_template(n, exposure, note):
    """A deployed one-flag profile, an experiment on that flag and one run of it."""
    flags = json.dumps({"version": "1", "flags": {_KEY: {"name": "Quick reorder"}},
                        "values": {_KEY: {"enabled": False}}})
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Application": {"Type": "AWS::AppConfig::Application", "Properties": {"Name": n["a"]}},
            "Stage": {"Type": "AWS::AppConfig::Environment", "Properties": {
                "ApplicationId": {"Ref": "Application"}, "Name": n["e"]}},
            "Toggles": {"Type": "AWS::AppConfig::ConfigurationProfile", "Properties": {
                "ApplicationId": {"Ref": "Application"}, "Name": n["p"],
                "LocationUri": "hosted", "Type": "AWS.AppConfig.FeatureFlags"}},
            "TogglesV1": {"Type": "AWS::AppConfig::HostedConfigurationVersion", "Properties": {
                "ApplicationId": {"Ref": "Application"}, "ConfigurationProfileId": {"Ref": "Toggles"},
                "Content": flags, "ContentType": "application/json"}},
            "AllAtOnce": {"Type": "AWS::AppConfig::DeploymentStrategy", "Properties": {
                "Name": n["s"], "DeploymentDurationInMinutes": 0, "GrowthFactor": 100,
                "FinalBakeTimeInMinutes": 0, "ReplicateTo": "NONE"}},
            "Ship": {"Type": "AWS::AppConfig::Deployment", "Properties": {
                "ApplicationId": {"Ref": "Application"}, "EnvironmentId": {"Ref": "Stage"},
                "ConfigurationProfileId": {"Ref": "Toggles"},
                "ConfigurationVersion": {"Ref": "TogglesV1"},
                "DeploymentStrategyId": {"Ref": "AllAtOnce"}}},
            "Study": {"Type": "AWS::AppConfig::ExperimentDefinition", "DependsOn": "TogglesV1",
                      "Properties": {
                          "ApplicationIdentifier": {"Ref": "Application"}, "Name": n["x"],
                          "ConfigurationProfileIdentifier": {"Ref": "Toggles"},
                          "EnvironmentIdentifier": {"Ref": "Stage"}, "FlagKey": _KEY,
                          "AudienceRule": '(eq $plan "pro")',
                          "Control": {"Weight": 60, "Enabled": False},
                          "Treatments": [{"Weight": 40, "Enabled": True}]}},
            "Trial": {"Type": "AWS::AppConfig::ExperimentRun", "DependsOn": "Ship", "Properties": {
                "ApplicationIdentifier": {"Ref": "Application"},
                "ExperimentDefinitionIdentifier": {"Fn::GetAtt": ["Study", "Id"]},
                "Description": note, "ExposurePercentage": exposure}},
        },
        "Outputs": {
            "ApplicationId": {"Value": {"Ref": "Application"}},
            "StudyId": {"Value": {"Fn::GetAtt": ["Study", "Id"]}},
            "TrialRun": {"Value": {"Fn::GetAtt": ["Trial", "Run"]}},
        },
    })


def _run_view(appconfig, ids, run_no):
    got = appconfig.get_experiment_run(**ids, Run=run_no)
    return {k: got.get(k) for k in ("Run", "Description", "ExposurePercentage", "Status")}


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update changing an experiment run's description and exposure together fails and rolls back.

    AppConfig refuses metadata and exposure in one request and the run keeps both old values, while
    the same exposure change alone then updates the same run.
    """
    cf = ctx.client("cloudformation")
    appconfig = ctx.client("appconfig")
    n = {k: ctx.unique_name(f"sim2real-cfnxrb-{k}-") for k in "aepsx"}

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnxrb-"),
                            _stack_template(n, 5, "pilot cohort"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    ids = {"ApplicationIdentifier": out["ApplicationId"],
           "ExperimentDefinitionIdentifier": out["StudyId"]}
    run_no = int(out["TrialRun"])
    before = {"Run": run_no, "Description": "pilot cohort", "ExposurePercentage": 5.0,
              "Status": "RUNNING"}
    seen = _run_view(appconfig, ids, run_no)
    assert seen == before, f"created run reads {seen!r}, expected {before!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_stack_template(n, 25, "wider cohort"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"two-attribute update ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Trial", "UPDATE_FAILED")
    got = handler_reason(reason, ctx.account)
    want = (
        "1 validation error detected: Value wider cohort at 'description' failed to satisfy"
        " constraint: Cannot update metadata and deployment attributes in the same request"
        " (Service: AppConfig, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
        "InvalidRequest",
    )
    assert got == want, f"handler reason {got!r}, expected {want!r}"
    seen = _run_view(appconfig, ids, run_no)
    assert seen == before, f"after the refused update the run reads {seen!r}, expected {before!r}"

    # The legal neighbour: only the exposure changes, and the same run takes it.
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_template(n, 25, "pilot cohort"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"exposure-only update ended {status!r}"
    after = until(lambda: _run_view(appconfig, ids, run_no),
                  lambda v: v["ExposurePercentage"] == 25.0)
    assert after == dict(before, ExposurePercentage=25.0), f"exposure-only update reads {after!r}"
    runs = paginate(appconfig, "list_experiment_runs", "Items", **ids)
    assert [r["Run"] for r in runs] == [run_no], f"ListExperimentRuns {runs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
