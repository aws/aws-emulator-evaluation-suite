"""retrier-field-out-of-type-or-range-fails-validation-and-create."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrier-field-out-of-type-or-range-fails-validation-and-create"
GROUP = "definition-validation"
SERVICES = ["stepfunctions"]

_TAG_LIST = [{"key": "sim2real", "value": CHECK}]

# (label, retrier field, value, the diagnostic message AWS gives for that field)
_BAD = [
    ("max-attempts-negative", "MaxAttempts", -1, "Minimum value is 0"),
    ("max-attempts-fraction", "MaxAttempts", 1.5, "Expected value of type Integer"),
    ("interval-negative", "IntervalSeconds", -5, "Minimum value is 0"),
    ("interval-string", "IntervalSeconds", "3", "Expected value of type Integer"),
    ("max-delay-zero", "MaxDelaySeconds", 0, "Minimum value is 1"),
    ("jitter-unknown", "JitterStrategy", "FOO", "Value should be one of the following: [NONE, FULL]"),
]
# In-range neighbours: zero is the lower bound for both fields.
_GOOD = [
    ("interval-zero", "IntervalSeconds", 0),
    ("max-attempts-zero", "MaxAttempts", 0),
]


def _definition(activity_arn: str, field: str, value) -> str:
    retrier = {"ErrorEquals": ["States.ALL"], field: value}
    return json.dumps({
        "StartAt": "Work",
        "States": {"Work": {
            "Type": "Task", "Resource": activity_arn, "Retry": [retrier], "End": True,
        }},
    })


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message, status) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create_or_clean(ctx, sfn, name: str, definition: str, role_arn: str):
    """CreateStateMachine whose unexpected success still registers the machine's delete."""
    arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                   type="STANDARD", tags=_TAG_LIST)["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn
    ), f"stateMachineArn {arn!r} is not the ARN of a machine named {name!r}"
    return arn


def _create_with_role_retry(sfn, **kwargs):
    """CreateStateMachine, retried only while a fresh role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A retrier with MaxAttempts -1 or 1.5, IntervalSeconds -5 or "3", MaxDelaySeconds 0 or
    JitterStrategy FOO fails validation and CreateStateMachine with the field's own message;
    IntervalSeconds 0 and MaxAttempts 0 validate OK and create.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-retrier-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"role Arn {role_arn!r} is not the ARN of {role_name!r}"

    activity_name = ctx.unique_name("sim2real-retrier-act-")
    activity_arn = sfn.create_activity(name=activity_name, tags=_TAG_LIST)["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:activity:{re.escape(activity_name)}",
        activity_arn), f"activityArn {activity_arn!r} is not the ARN of {activity_name!r}"

    created = []
    for label, field, value in _GOOD:
        definition = _definition(activity_arn, field, value)
        verdict = sfn.validate_state_machine_definition(definition=definition, type="STANDARD")
        assert (verdict["result"], verdict["diagnostics"]) == ("OK", []), (
            f"{field}={value!r} is in range, so validation must be OK with no ERROR diagnostic; "
            f"got {verdict['result']!r} {verdict['diagnostics']!r}"
        )
        name = ctx.unique_name(f"sim2real-{label}-")
        sm_arn = _create_with_role_retry(
            sfn, name=name, definition=definition, roleArn=role_arn, type="STANDARD",
            tags=_TAG_LIST)["stateMachineArn"]
        ctx.on_cleanup(_teardown(lambda a=sm_arn: sfn.delete_state_machine(stateMachineArn=a),
                                 "StateMachineDoesNotExist"))
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}",
            sm_arn), f"stateMachineArn {sm_arn!r} is not the ARN of a machine named {name!r}"
        stored = sfn.describe_state_machine(stateMachineArn=sm_arn)["definition"]
        assert json.loads(stored) == json.loads(definition), (
            f"the created machine with {field}={value!r} stores {stored!r}, not the sent definition"
        )
        created.append(name)

    refused = []
    for label, field, value, message in _BAD:
        definition = _definition(activity_arn, field, value)
        location = f"/States/Work/Retry[0]/{field}"
        verdict = sfn.validate_state_machine_definition(definition=definition, type="STANDARD")
        assert verdict["result"] == "FAIL", (
            f"{field}={value!r} must fail validation; result was {verdict['result']!r}"
        )
        errors = [d for d in verdict["diagnostics"] if d["severity"] == "ERROR"]
        assert errors == [{"severity": "ERROR", "code": "SCHEMA_VALIDATION_FAILED",
                           "message": message, "location": location}], (
            f"{field}={value!r}: expected one SCHEMA_VALIDATION_FAILED {message!r} at {location}; "
            f"got {verdict['diagnostics']!r}"
        )
        name = ctx.unique_name(f"sim2real-{label}-")
        got = _refusal(lambda d=definition, n=name: _create_or_clean(ctx, sfn, n, d, role_arn))
        assert got == (
            "InvalidDefinition",
            f"Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: {message} at {location}'",
            400,
        ), f"CreateStateMachine with {field}={value!r} answered {got!r}"
        refused.append(name)

    listed = {m["name"] for page in sfn.get_paginator("list_state_machines").paginate()
              for m in page["stateMachines"]}
    assert set(created) <= listed, f"accepted machines {created!r} missing from ListStateMachines"
    leaked = sorted(set(refused) & listed)
    assert not leaked, f"refused definitions still produced state machines: {leaked!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
