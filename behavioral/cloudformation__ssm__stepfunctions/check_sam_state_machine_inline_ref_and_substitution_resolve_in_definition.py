"""sam-state-machine-inline-ref-and-substitution-resolve-in-definition."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "sam-state-machine-inline-ref-and-substitution-resolve-in-definition"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm", "stepfunctions"]

_CAPS = ["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"]
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _budget_s(ctx, cap, floor=60.0):
    """A wait bound: ``cap`` seconds, cut to what the runner leaves, never below ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _wait_for(read, done, budget_s, what):
    """Read until ``done(value)``; the pause starts at 2 s and grows to 6 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 6.0)


def _stack_state(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _remove_stack(ctx, cf, stack_id):
    """Delete by StackId once any create settles; raise unless DELETE_COMPLETE."""
    state = _stack_state(cf, stack_id)
    if state == "DELETE_COMPLETE":
        return
    if state != "REVIEW_IN_PROGRESS":
        _wait_for(lambda: _stack_state(cf, stack_id), _SETTLED.__contains__,
                  _budget_s(ctx, 300.0, floor=30.0), "stack before delete")
    cf.delete_stack(StackName=stack_id)
    state = _wait_for(lambda: _stack_state(cf, stack_id),
                      {"DELETE_COMPLETE", "DELETE_FAILED"}.__contains__,
                      _budget_s(ctx, 300.0, floor=30.0), "stack delete")
    if state != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {state!r}")


def _sam_template(machine, result, substitutions=None, param=None):
    """A SAM template: one inline-definition state machine, optionally beside a parameter."""
    props = {"Name": machine, "Definition": {
        "StartAt": "Emit",
        "States": {"Emit": {"Type": "Pass", "Result": result, "End": True}},
    }}
    if substitutions is not None:
        props["DefinitionSubstitutions"] = substitutions
    res = {"Machine": {"Type": "AWS::Serverless::StateMachine", "Properties": props}}
    if param is not None:
        res["Param"] = {"Type": "AWS::SSM::Parameter",
                        "Properties": {"Name": param, "Type": "String", "Value": "held"}}
    return json.dumps({"Transform": "AWS::Serverless-2016-10-31", "Resources": res})


def _deploy(ctx, cf, name, template):
    """CREATE change set with the SAM capabilities, then execute it; return the StackId."""
    made = {}
    ctx.on_cleanup(lambda: made.get("id") and _remove_stack(ctx, cf, made["id"]))
    resp = cf.create_change_set(StackName=name, ChangeSetName="deploy", ChangeSetType="CREATE",
                                TemplateBody=template, Capabilities=_CAPS,
                                Tags=[{"Key": "sim2real", "Value": name}])
    made["id"] = resp["StackId"]
    assert f":stack/{name}/" in resp["StackId"] and ":changeSet/deploy/" in resp["Id"], (
        f"CreateChangeSet ids {resp!r}")
    cs = _wait_for(lambda: cf.describe_change_set(ChangeSetName=resp["Id"]),
                   lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"),
                   _budget_s(ctx, 180.0), "change set")
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {cs['Status']!r}"
    cf.execute_change_set(ChangeSetName=resp["Id"])
    return made["id"]


def _processed_machine(cf, stack_id):
    """The processed template's state machine: (definition dict, DefinitionSubstitutions)."""
    out = cf.get_template(StackName=stack_id, TemplateStage="Processed")
    assert set(out["StagesAvailable"]) == {"Original", "Processed"}, f"{out['StagesAvailable']!r}"
    body = out["TemplateBody"]
    body = json.loads(body) if isinstance(body, str) else body
    machines = {k: v for k, v in body["Resources"].items()
                if v["Type"] == "AWS::StepFunctions::StateMachine"}
    assert list(machines) == ["Machine"], f"processed state machines {list(machines)!r}"
    props = machines["Machine"]["Properties"]
    text = props["DefinitionString"]
    if isinstance(text, dict):
        sep, parts = text["Fn::Join"]
        assert all(isinstance(p, str) for p in parts), f"DefinitionString parts {parts!r}"
        text = sep.join(parts)
    return json.loads(text), props.get("DefinitionSubstitutions")


def _run_machine(sfn, arn, budget_s):
    """Start one execution and return its parsed output once it SUCCEEDS."""
    run_arn = sfn.start_execution(stateMachineArn=arn)["executionArn"]
    assert run_arn.split(":")[5] == "execution", f"execution ARN {run_arn!r}"
    final = _wait_for(lambda: sfn.describe_execution(executionArn=run_arn),
                      lambda e: e["status"] != "RUNNING", budget_s, "execution")
    assert final["status"] == "SUCCEEDED", f"execution ended {final['status']!r}"
    return json.loads(final["output"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """SAM moves a Ref in an inline Definition into DefinitionSubstitutions and keeps ${Value}.

    Step Functions stores and runs the parameter name in one stack and the literal in the other.
    """
    cf = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    sfn = ctx.client("stepfunctions")
    ref_stack = ctx.unique_name("sim2real-xsvc-samref-")
    sub_stack = ctx.unique_name("sim2real-xsvc-samsub-")
    param = f"{ref_stack}-param"

    ref_id = _deploy(ctx, cf, ref_stack, _sam_template(
        f"{ref_stack}-sm", {"Ref": "Param"}, param=param))
    sub_id = _deploy(ctx, cf, sub_stack, _sam_template(
        f"{sub_stack}-sm", "${Value}", substitutions={"Value": "v"}))
    for stack_id in (ref_id, sub_id):
        state = _wait_for(lambda s=stack_id: _stack_state(cf, s), _SETTLED.__contains__,
                          _budget_s(ctx, 400.0), "stack create")
        assert state == "CREATE_COMPLETE", f"stack ended {state!r}"

    held = ssm.get_parameter(Name=param)["Parameter"]
    assert (held["Name"], held["Value"]) == (param, "held"), f"parameter reads {held!r}"

    for stack_id, name, want in ((ref_id, f"{ref_stack}-sm", param),
                                 (sub_id, f"{sub_stack}-sm", "v")):
        arn = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Machine")[
            "StackResourceDetail"]["PhysicalResourceId"]
        assert arn.split(":")[5:7] == ["stateMachine", name], f"state machine ARN {arn!r}"
        live = sfn.describe_state_machine(stateMachineArn=arn)
        result = json.loads(live["definition"])["States"]["Emit"]["Result"]
        assert (live["name"], live["status"], result) == (name, "ACTIVE", want), (
            f"state machine {live['name']!r} {live['status']!r} stores Result {result!r}")
        output = _run_machine(sfn, arn, _budget_s(ctx, 120.0, floor=30.0))
        assert output == want, f"execution output {output!r}, expected {want!r}"

    ref_def, ref_subs = _processed_machine(cf, ref_id)
    keys = [k for k, v in (ref_subs or {}).items() if v == {"Ref": "Param"}]
    assert len(keys) == 1 and set(ref_subs) == set(keys), f"substitutions {ref_subs!r}"
    got = ref_def["States"]["Emit"]["Result"]
    assert got == "${" + keys[0] + "}", f"processed Result {got!r} for key {keys[0]!r}"
    sub_def, sub_subs = _processed_machine(cf, sub_id)
    got = (sub_def["States"]["Emit"]["Result"], sub_subs)
    assert got == ("${Value}", {"Value": "v"}), f"processed Result and substitutions {got!r}"

    for stack_id in (ref_id, sub_id):
        _remove_stack(ctx, cf, stack_id)
    missing = ssm.get_parameters(Names=[param])["InvalidParameters"]
    assert missing == [param], f"parameter after stack delete: invalid={missing!r}"
    own = {f"{ref_stack}-sm", f"{sub_stack}-sm"}
    left = _wait_for(lambda: own & {m["name"] for page in sfn.get_paginator(
        "list_state_machines").paginate() for m in page["stateMachines"]},
        lambda found: not found, _budget_s(ctx, 120.0, floor=30.0), "state machines listed")
    assert left == set(), f"state machines still listed: {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
