"""deploy-cfn-appconfig-experiment-run-round-trip-update-then-stop-on-removal."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-appconfig-experiment-run-round-trip-update-then-stop-on-removal"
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


# ---- Template and run() ----

_FLAG = "basket_banner"


def _flag_document():
    """A feature-flag document declaring one boolean flag, switched off."""
    return json.dumps({
        "version": "1",
        "flags": {_FLAG: {"name": "Basket banner"}},
        "values": {_FLAG: {"enabled": False}},
    })


def _template(names, exposure, run_note, with_run=True):
    """An app, environment, flag profile, deployed flag version, experiment and (optionally) a run."""
    resources = {
        "App": {"Type": "AWS::AppConfig::Application", "Properties": {"Name": names["app"]}},
        "Env": {"Type": "AWS::AppConfig::Environment", "Properties": {
            "ApplicationId": {"Ref": "App"}, "Name": names["env"]}},
        "Flags": {"Type": "AWS::AppConfig::ConfigurationProfile", "Properties": {
            "ApplicationId": {"Ref": "App"}, "Name": names["profile"],
            "LocationUri": "hosted", "Type": "AWS.AppConfig.FeatureFlags"}},
        "FlagsV1": {"Type": "AWS::AppConfig::HostedConfigurationVersion", "Properties": {
            "ApplicationId": {"Ref": "App"}, "ConfigurationProfileId": {"Ref": "Flags"},
            "Content": _flag_document(), "ContentType": "application/json"}},
        "Instant": {"Type": "AWS::AppConfig::DeploymentStrategy", "Properties": {
            "Name": names["strategy"], "DeploymentDurationInMinutes": 0, "GrowthFactor": 100,
            "FinalBakeTimeInMinutes": 0, "ReplicateTo": "NONE"}},
        "Rollout": {"Type": "AWS::AppConfig::Deployment", "Properties": {
            "ApplicationId": {"Ref": "App"}, "EnvironmentId": {"Ref": "Env"},
            "ConfigurationProfileId": {"Ref": "Flags"},
            "ConfigurationVersion": {"Ref": "FlagsV1"},
            "DeploymentStrategyId": {"Ref": "Instant"}}},
        "Trial": {"Type": "AWS::AppConfig::ExperimentDefinition", "DependsOn": "FlagsV1",
                  "Properties": {
                      "ApplicationIdentifier": {"Ref": "App"}, "Name": names["experiment"],
                      "ConfigurationProfileIdentifier": {"Ref": "Flags"},
                      "EnvironmentIdentifier": {"Ref": "Env"}, "FlagKey": _FLAG,
                      "AudienceRule": '(eq $tier "gold")',
                      "Control": {"Weight": 50, "Enabled": False},
                      "Treatments": [{"Weight": 50, "Enabled": True}]}},
    }
    outputs = {
        "AppId": {"Value": {"Ref": "App"}},
        "TrialId": {"Value": {"Fn::GetAtt": ["Trial", "Id"]}},
    }
    if with_run:
        resources["Pass"] = {"Type": "AWS::AppConfig::ExperimentRun", "DependsOn": "Rollout",
                             "Properties": {
                                 "ApplicationIdentifier": {"Ref": "App"},
                                 "ExperimentDefinitionIdentifier": {"Fn::GetAtt": ["Trial", "Id"]},
                                 "Description": run_note, "ExposurePercentage": exposure,
                                 "Tags": [{"Key": "sim2real-run", "Value": names["app"]}]}}
        outputs.update({
            "PassRef": {"Value": {"Ref": "Pass"}},
            "PassRun": {"Value": {"Fn::GetAtt": ["Pass", "Run"]}},
            "PassStatus": {"Value": {"Fn::GetAtt": ["Pass", "Status"]}},
            "PassAppId": {"Value": {"Fn::GetAtt": ["Pass", "ApplicationId"]}},
            "PassTrialId": {"Value": {"Fn::GetAtt": ["Pass", "ExperimentDefinitionId"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _settled_update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {[(e['LogicalResourceId'], e.get('ResourceStatusReason')) for e in stack_events(cf, stack_id) if e['ResourceStatus'] == 'UPDATE_FAILED']!r}"
    )


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation experiment run reads back through AppConfig, updates in place, stops on removal.

    Ref, GetAtt, description, exposure and tags match GetExperimentRun and ListExperimentRuns; dropping
    the run from the stack ends it as DONE, and deleting the stack makes the same read not found.
    """
    cf = ctx.client("cloudformation")
    appconfig = ctx.client("appconfig")
    stack = ctx.unique_name("sim2real-cfnacx-run-")
    names = {k: ctx.unique_name(f"sim2real-cfnacx-{k}-")
             for k in ("app", "env", "profile", "strategy", "experiment")}

    stack_id = create_stack(ctx, cf, stack, _template(names, 10, "first exposure"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    app_id, trial_id, run_no = out["AppId"], out["TrialId"], out["PassRun"]
    ids = {"ApplicationIdentifier": app_id, "ExperimentDefinitionIdentifier": trial_id}

    # Ref against an independent list of the definition's runs, never a read keyed by the Ref.
    listed = until(lambda: paginate(appconfig, "list_experiment_runs", "Items", **ids), bool)
    assert [str(r["Run"]) for r in listed] == [run_no], f"ListExperimentRuns {listed!r}"
    assert out["PassRef"] == f"{app_id}|{trial_id}|{run_no}", f"Ref {out['PassRef']!r}"
    assert (out["PassAppId"], out["PassTrialId"]) == (app_id, trial_id), (
        f"GetAtt ApplicationId/ExperimentDefinitionId {out['PassAppId']!r}/{out['PassTrialId']!r}"
    )

    got = appconfig.get_experiment_run(**ids, Run=int(run_no))
    seen = {k: got.get(k) for k in ("ApplicationId", "ExperimentDefinitionId", "Run", "Description",
                                    "ExposurePercentage", "Status")}
    want = {"ApplicationId": app_id, "ExperimentDefinitionId": trial_id, "Run": int(run_no),
            "Description": "first exposure", "ExposurePercentage": 10.0, "Status": "RUNNING"}
    assert seen == want, f"GetExperimentRun {seen!r}, expected {want!r}"
    assert out["PassStatus"] == got["Status"], f"GetAtt Status {out['PassStatus']!r}"
    started = got["StartedAt"]

    partition = stack_id.split(":")[1]
    run_arn = (f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"
               f"/experimentdefinition/{trial_id}/experimentrun/{run_no}")
    run_tags = appconfig.list_tags_for_resource(ResourceArn=run_arn)["Tags"]
    assert run_tags.get("sim2real-run") == names["app"], f"run tags {run_tags!r}"
    assert run_tags.get("sim2real") == stack, f"stack tag on the run {run_tags!r}"

    # In place: a raised exposure keeps the same run, started at the same time.
    _settled_update(cf, stack_id, _template(names, 35, "first exposure"))
    assert stack_outputs(cf, stack_id)["PassRun"] == run_no, "the update replaced the run"
    raised = until(lambda: appconfig.get_experiment_run(**ids, Run=int(run_no)),
                   lambda r: r.get("ExposurePercentage") == 35.0)
    seen = {k: raised.get(k) for k in ("Description", "ExposurePercentage", "Status", "StartedAt")}
    assert seen == {"Description": "first exposure", "ExposurePercentage": 35.0,
                    "Status": "RUNNING", "StartedAt": started}, f"after update {seen!r}"

    # Dropping only the run stops it: the record stays, DONE, while the definition still answers.
    _settled_update(cf, stack_id, _template(names, 35, "first exposure", with_run=False))
    ended = until(lambda: appconfig.get_experiment_run(**ids, Run=int(run_no)),
                  lambda r: r.get("Status") == "DONE")
    assert ended.get("EndedAt") is not None and ended["Run"] == int(run_no), f"stopped {ended!r}"
    trial = appconfig.get_experiment_definition(**ids)
    assert trial["Id"] == trial_id, f"definition read {trial!r}"
    not_running = ("BadRequestException",
                   f"Experiment run {run_no} for experiment definition {trial_id} is not running.")
    expect_error(lambda: appconfig.stop_experiment_run(**ids, Run=int(run_no)), *not_running)

    delete_stack(cf, stack_id)
    until_raises(lambda: appconfig.get_application(ApplicationId=app_id))
    app_gone = ("ResourceNotFoundException",
                f"Application with Id {app_id} could not be found for account {ctx.account}.")
    expect_error(lambda: appconfig.get_experiment_run(**ids, Run=int(run_no)), *app_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
