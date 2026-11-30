"""jsonata-type-names-each-json-value-kind."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-type-names-each-json-value-kind"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _machine(ctx, definition):
    """A STANDARD state machine behind a fresh role, retried while the role propagates."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-type-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-type-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _finished(ctx, sm_arn, payload):
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    sfn = ctx.client("stepfunctions")
    ex_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, f"execution still RUNNING at the deadline: {desc!r}"
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$type names the JSON kind of each value a JSONata state reads from its input, "function"
    for a built-in or a lambda, and the string "undefined" for a path the input lacks.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    definition = {"QueryLanguage": "JSONata", "StartAt": "Classify", "States": {"Classify": {
        "Type": "Pass",
        "Output": {
            "text": "{% $type($states.input.text) %}",
            "blank": "{% $type($states.input.blank) %}",
            "whole": "{% $type($states.input.whole) %}",
            "fraction": "{% $type($states.input.fraction) %}",
            "flag": "{% $type($states.input.flag) %}",
            "nothing": "{% $type($states.input.nothing) %}",
            "list": "{% $type($states.input.list) %}",
            "empty_list": "{% $type($states.input.empty_list) %}",
            "record": "{% $type($states.input.record) %}",
            "builtin": "{% $type($sum) %}",
            "lambda": "{% $type(function($x){ $x }) %}",
            "missing": "{% $type($states.input.absent) %}",
        },
        "End": True,
    }}}
    payload = {"text": "ładny", "blank": "", "whole": 12, "fraction": -0.25, "flag": False,
               "nothing": None, "list": [1, "two"], "empty_list": [], "record": {"k": [1]}}
    desc = _finished(ctx, _machine(ctx, definition), payload)
    assert desc["status"] == "SUCCEEDED", (
        f"$type over input values must succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    want = {"text": "string", "blank": "string", "whole": "number", "fraction": "number",
            "flag": "boolean", "nothing": "null", "list": "array", "empty_list": "array",
            "record": "object", "builtin": "function", "lambda": "function",
            "missing": "undefined"}
    wrong = {k: out.get(k) for k in want if out.get(k) != want[k]}
    assert not wrong, f"$type results differ from the JSON kinds; got {wrong!r}, want {want!r}"
    assert set(out) == set(want), f"output keys must be exactly {sorted(want)!r}, got {sorted(out)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
