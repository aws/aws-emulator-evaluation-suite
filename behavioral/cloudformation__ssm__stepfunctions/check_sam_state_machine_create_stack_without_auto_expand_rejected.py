"""sam-state-machine-create-stack-without-auto-expand-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sam-state-machine-create-stack-without-auto-expand-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm", "stepfunctions"]

_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _left_s(ctx, cap, floor=60.0):
    """``cap`` seconds, or less when the runner's budget is nearly spent, never under ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _await(read, done, budget_s, what):
    """Poll ``read`` until ``done`` holds, backing off 2 s to 6 s; return the last read."""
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


def _gone_stack(ctx, cf, name):
    """Delete the named stack if CloudFormation ever accepted it; raise unless DELETE_COMPLETE."""
    try:
        stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {name} does not exist":
            return
        raise

    def state():
        return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]

    if state() == "DELETE_COMPLETE":
        return
    _await(state, _DONE.__contains__, _left_s(ctx, 300.0, floor=30.0), "stack before delete")
    cf.delete_stack(StackName=stack_id)
    end = _await(state, {"DELETE_COMPLETE", "DELETE_FAILED"}.__contains__,
                 _left_s(ctx, 300.0, floor=30.0), "stack delete")
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _refused(fn, want):
    """Assert ``fn()`` raises exactly ``want`` = (code, message); an accepted call fails."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected {want!r} but the call succeeded: {result!r}")


def _expect_absent(sfn, ssm, machine, param):
    """Neither the state machine nor the parameter exists."""
    names = {m["name"] for page in sfn.get_paginator("list_state_machines").paginate()
             for m in page["stateMachines"]}
    assert machine not in names, f"state machine {machine!r} exists"
    invalid = ssm.get_parameters(Names=[param])["InvalidParameters"]
    assert invalid == [param], f"parameter {param!r} readable: invalid={invalid!r}"


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a SAM template unless CAPABILITY_AUTO_EXPAND is acknowledged.

    Nothing is created; the identical call with the capability deploys the machine and parameter.
    """
    cf = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    sfn = ctx.client("stepfunctions")
    stack = ctx.unique_name("sim2real-xsvc-samcap-")
    machine, param = f"{stack}-sm", f"{stack}-param"
    template = json.dumps({"Transform": "AWS::Serverless-2016-10-31", "Resources": {
        "Param": {"Type": "AWS::SSM::Parameter",
                  "Properties": {"Name": param, "Type": "String", "Value": "kept"}},
        "Machine": {"Type": "AWS::Serverless::StateMachine", "Properties": {
            "Name": machine,
            "Definition": {"StartAt": "Hold", "States": {
                "Hold": {"Type": "Pass", "Result": {"Ref": "Param"}, "End": True}}},
        }},
    }})
    ctx.on_cleanup(lambda: _gone_stack(ctx, cf, stack))

    def create(caps):
        return cf.create_stack(StackName=stack, TemplateBody=template, Capabilities=caps,
                               Tags=[{"Key": "sim2real", "Value": stack}])

    _refused(lambda: create(["CAPABILITY_IAM"]),
             ("InsufficientCapabilitiesException",
              "Requires capabilities : [CAPABILITY_AUTO_EXPAND]"))
    _refused(lambda: cf.describe_stacks(StackName=stack),
             ("ValidationError", f"Stack with id {stack} does not exist"))
    _expect_absent(sfn, ssm, machine, param)

    # The identical call with the capability acknowledged deploys both resources.
    stack_id = create(["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"])["StackId"]
    assert f":stack/{stack}/" in stack_id, f"StackId {stack_id!r}"
    end = _await(lambda: cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                 _DONE.__contains__, _left_s(ctx, 400.0), "stack create")
    assert end == "CREATE_COMPLETE", f"stack ended {end!r}"
    arn = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Machine")[
        "StackResourceDetail"]["PhysicalResourceId"]
    result = json.loads(sfn.describe_state_machine(stateMachineArn=arn)["definition"])[
        "States"]["Hold"]["Result"]
    assert result == param, f"deployed machine Result {result!r}, expected {param!r}"
    value = ssm.get_parameter(Name=param)["Parameter"]["Value"]
    assert value == "kept", f"parameter value {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
