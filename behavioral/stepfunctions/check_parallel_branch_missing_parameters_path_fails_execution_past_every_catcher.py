"""parallel-branch-missing-parameters-path-fails-execution-past-every-catcher."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-missing-parameters-path-fails-execution-past-every-catcher"
GROUP = "errors"
SERVICES = ["stepfunctions"]

#: The catchers the Parallel carries; none of them may see a failed Parameters path.
_CATCHERS = ("States.ParameterPathFailure", "States.ALL")


def _sink(error_name: str) -> str:
    return "Caught" + error_name.replace(".", "")


def _definition() -> dict:
    states = {
        "Label": {
            "Type": "Parallel",
            "Branches": [{
                "StartAt": "Address",
                "States": {"Address": {
                    "Type": "Pass",
                    "Parameters": {"zip.$": "$.order.zip", "kind": "label"},
                    "End": True,
                }},
            }],
            "Catch": [{"ErrorEquals": [e], "ResultPath": "$.fault", "Next": _sink(e)}
                      for e in _CATCHERS],
            "End": True,
        },
    }
    for e in _CATCHERS:
        states[_sink(e)] = {"Type": "Pass", "Result": e, "ResultPath": "$.by", "End": True}
    return {"StartAt": "Label", "States": states}


def _absent(call, code: str) -> bool:
    """True when ``call`` raises ``code``; any other error propagates."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-pp-role-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "states.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _state_machine(ctx, sfn, role_arn) -> str:
    name = ctx.unique_name("sim2real-sfn-pp-")
    arn = None
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(_definition()),
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # The new role is not assumable by Step Functions until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 8))

    def _remove():
        if _absent(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                   "StateMachineDoesNotExist"):
            return
        # With no open execution, DELETING means the delete is final.
        for _ in range(15):
            try:
                if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                    return
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    return
                raise
            time.sleep(1)
        raise AssertionError("the state machine still exists after its delete")

    ctx.on_cleanup(_remove)
    return arn


def _terminal(ctx, sfn, machine_arn, doc) -> dict:
    exe = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(doc))["executionArn"]
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 240.0) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=exe)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution for {doc!r} never left RUNNING")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Parameters path missing from a Parallel branch's input fails the whole execution with
    States.Runtime, which neither a States.ParameterPathFailure nor a States.ALL catcher catches.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _state_machine(ctx, sfn, _execution_role(ctx))

    present = _terminal(ctx, sfn, machine_arn, {"order": {"zip": "98101"}})
    assert present["status"] == "SUCCEEDED", (
        f"with $.order.zip present the execution ended {present['status']!r} "
        f"({present.get('error')!r}), expected SUCCEEDED"
    )
    assert json.loads(present["output"]) == [{"zip": "98101", "kind": "label"}], (
        f"the Parallel output was {present.get('output')!r}, expected the branch's built Parameters"
    )

    missing = _terminal(ctx, sfn, machine_arn, {"order": {"street": "Main"}})
    assert missing["status"] == "FAILED", (
        f"with $.order.zip absent the execution ended {missing['status']!r} "
        f"(output {missing.get('output')!r}); a failed path must not be caught"
    )
    assert missing.get("error") == "States.Runtime", (
        f"the execution failed with {missing.get('error')!r}, expected States.Runtime"
    )

    events = []
    pages = sfn.get_paginator("get_execution_history").paginate(
        executionArn=missing["executionArn"])
    for page in pages:
        events.extend(page["events"])
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if "stateEnteredEventDetails" in e]
    caught = [n for n in entered if n in {_sink(c) for c in _CATCHERS}]
    assert caught == [], f"a catcher state was entered for a failed Parameters path: {caught!r}"
    kinds = [e["type"] for e in events]
    assert kinds[-1] == "ExecutionFailed", (
        f"the history ends with {kinds[-1]!r}, expected ExecutionFailed: {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
