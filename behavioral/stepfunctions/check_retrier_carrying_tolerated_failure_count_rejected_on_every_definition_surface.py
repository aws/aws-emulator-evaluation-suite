"""retrier-carrying-tolerated-failure-count-rejected-on-every-definition-surface."""
from __future__ import annotations

import copy
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrier-carrying-tolerated-failure-count-rejected-on-every-definition-surface"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_WHERE = "/States/Pack/Retry[0]"
_REFUSAL = (
    "InvalidDefinition",
    "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Field "
    f"'ToleratedFailureCount' is not supported at {_WHERE}'",
)
_BOXES = [{"box": 1, "fragile": False}, {"box": 2, "fragile": True}]

# The legal neighbour: ToleratedFailureCount on the Distributed Map itself, beside a plain retrier.
_LEGAL = {
    "StartAt": "Pack",
    "States": {
        "Pack": {
            "Type": "Map",
            "ItemsPath": "$.boxes",
            "ToleratedFailureCount": 1,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                "StartAt": "Fragile",
                "States": {
                    "Fragile": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.fragile", "BooleanEquals": True,
                                     "Next": "Broken"}],
                        "Default": "Packed",
                    },
                    "Broken": {"Type": "Fail", "Error": "Box.Broken", "Cause": "fragile"},
                    "Packed": {"Type": "Pass", "End": True},
                },
            },
            "Retry": [{"ErrorEquals": ["States.ExceedToleratedFailureThreshold"],
                       "IntervalSeconds": 2, "MaxAttempts": 1}],
            "ResultPath": "$.packed",
            "End": True,
        }
    },
}


def _with_retrier_count() -> dict:
    """The legal definition with ToleratedFailureCount also set inside its retrier."""
    doc = copy.deepcopy(_LEGAL)
    doc["States"]["Pack"]["Retry"][0]["ToleratedFailureCount"] = 1
    return doc


def _absorb(action, *gone: str):
    """Run ``action`` in cleanup; only the ``gone`` codes are swallowed."""

    def go() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raised; an accepted call raises AssertionError."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the definition was accepted, expected InvalidDefinition: {got!r}")


def _states_role(ctx, iam, machine: str) -> str:
    """A role allowed to start and read the one machine's child executions."""
    name = ctx.unique_name("sim2real-sfn-rtc-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
         "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_absorb(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    head = f"arn:aws:states:{ctx.region}:{ctx.account}"
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{head}:stateMachine:{machine}"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": [f"{head}:execution:{machine}:*", f"{head}:execution:{machine}/*"]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="pack", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_absorb(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pack"),
                           "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """DeleteStateMachine, then wait for DELETING or not-found so the role is removed after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(30):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(1.0)
    raise AssertionError("the state machine did not reach DELETING within 30 s")


def _end_execution(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _wait_done(ctx, sfn, arn: str) -> dict:
    """Bounded DescribeExecution poll until the execution is not RUNNING."""
    left = ctx.time_left()
    limit = time.monotonic() + (180.0 if left is None else max(30.0, min(180.0, left - 60.0)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > limit:
            raise AssertionError("the control execution did not finish within its budget")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """ToleratedFailureCount inside a retrier is refused by ValidateStateMachineDefinition,
    CreateStateMachine and UpdateStateMachine, creating and changing nothing; on the Distributed
    Map itself the same field is accepted and tolerates the failed item at run time.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    good_name = ctx.unique_name("sim2real-sfn-rtc-ok-")
    bad_name = ctx.unique_name("sim2real-sfn-rtc-bad-")
    role_arn = _states_role(ctx, iam, good_name)
    time.sleep(10)  # fixed-wait: IAM role propagation exposes no condition to poll

    legal_text = json.dumps(_LEGAL)
    broken_text = json.dumps(_with_retrier_count())

    verdict = sfn.validate_state_machine_definition(definition=legal_text, type="STANDARD")
    assert verdict["result"] == "OK", f"the legal definition should validate OK: {verdict!r}"
    verdict = sfn.validate_state_machine_definition(definition=broken_text, type="STANDARD")
    found = [(d["severity"], d["code"], d["message"], d.get("location"))
             for d in verdict["diagnostics"]]
    assert verdict["result"] == "FAIL" and found == [
        ("ERROR", "SCHEMA_VALIDATION_FAILED", "Field 'ToleratedFailureCount' is not supported",
         _WHERE)], (
        f"validation should FAIL with one SCHEMA_VALIDATION_FAILED at {_WHERE}, got "
        f"result={verdict['result']!r} diagnostics={found!r}"
    )

    good_arn = None
    for attempt in range(1, 11):
        try:
            good_arn = sfn.create_state_machine(
                name=good_name, definition=legal_text, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
            time.sleep(min(10.0, 2.0 * attempt))
    ctx.on_cleanup(_absorb(lambda: _drop_machine(sfn, good_arn), "StateMachineDoesNotExist"))

    bad_arn = good_arn.rsplit(":", 1)[0] + ":" + bad_name
    ctx.on_cleanup(_absorb(lambda: _drop_machine(sfn, bad_arn), "StateMachineDoesNotExist"))
    got = _refused(lambda: sfn.create_state_machine(
        name=bad_name, definition=broken_text, roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    ))
    assert got == _REFUSAL, f"CreateStateMachine should answer {_REFUSAL!r}, got {got!r}"
    missing = _refused(lambda: sfn.describe_state_machine(stateMachineArn=bad_arn))
    assert missing == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{bad_arn}'"), (
        f"the refused create must leave no machine behind, DescribeStateMachine gave {missing!r}"
    )

    got = _refused(lambda: sfn.update_state_machine(stateMachineArn=good_arn,
                                                    definition=broken_text))
    assert got == _REFUSAL, f"UpdateStateMachine should answer {_REFUSAL!r}, got {got!r}"
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=good_arn)["definition"])
    assert stored == _LEGAL, f"the refused update changed the stored definition to {stored!r}"

    ex = sfn.start_execution(stateMachineArn=good_arn,
                             input=json.dumps({"boxes": _BOXES}))["executionArn"]
    ctx.on_cleanup(_absorb(lambda: _end_execution(sfn, ex), "ExecutionDoesNotExist"))
    done = _wait_done(ctx, sfn, ex)
    assert done["status"] == "SUCCEEDED", (
        f"one failed box at the Map's ToleratedFailureCount=1 should succeed, got "
        f"{done['status']!r} error={done.get('error')!r}"
    )
    runs = [r for page in sfn.get_paginator("list_map_runs").paginate(executionArn=ex)
            for r in page["mapRuns"]]
    assert len(runs) == 1, f"the tolerated failure should need no retry, got {len(runs)} Map Runs"
    counts = sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])["itemCounts"]
    assert (counts["failed"], counts["succeeded"]) == (1, 1), (
        f"the Map Run should count 1 failed and 1 succeeded box, got {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
