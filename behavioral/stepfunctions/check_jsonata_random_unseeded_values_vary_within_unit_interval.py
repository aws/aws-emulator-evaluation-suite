"""jsonata-random-unseeded-values-vary-within-unit-interval."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-random-unseeded-values-vary-within-unit-interval"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_SERVICE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_END_STATES = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_DRAWS = 16


def _teardown(undo, *not_found):
    """Wrap ``undo`` so a failed delete raises unless it is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _provision(ctx, definition):
    """Make the execution role and a STANDARD machine from ``definition``."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-rand-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_SERVICE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    for n in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-rand-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A fresh role's trust relationship takes a few seconds to reach the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or n == 9:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _stop_running(sfn, exec_arn):
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _complete(ctx, machine_arn, payload):
    """Start an execution and wait for DescribeExecution to report it ended."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("r-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=exec_arn: _stop_running(sfn, e), "ExecutionDoesNotExist"))
    left = ctx.time_left()
    span = 120.0 if left is None else max(10.0, min(120.0, left - 30))
    deadline = time.monotonic() + span
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _END_STATES:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution not finished after {span:.0f}s: {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$random() with no seed returns numbers n with 0 <= n < 1 that differ between calls, while a
    seed taken from the input gives the same number in two separate executions.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Draw",
        "States": {"Draw": {
            "Type": "Pass",
            "Output": {
                "draws": "{% $map([1..$states.input.n], function($i) { $random() }) %}",
                "seeded": "{% $random($states.input.seed) %}",
            },
            "End": True,
        }},
    }
    machine = _provision(ctx, definition)
    outputs = []
    for _ in range(2):
        desc = _complete(ctx, machine, {"n": _DRAWS, "seed": 20240917})
        assert desc["status"] == "SUCCEEDED", (
            f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
            f"cause={desc.get('cause')!r}"
        )
        outputs.append(json.loads(desc["output"]))

    for out in outputs:
        draws = out.get("draws")
        assert isinstance(draws, list) and len(draws) == _DRAWS, (
            f"expected {_DRAWS} draws, got {draws!r}"
        )
        bad = [d for d in draws if isinstance(d, bool) or not isinstance(d, (int, float))
               or not 0 <= d < 1]
        assert bad == [], f"$random() returned values outside [0, 1): {bad!r}"
        # Sixteen independent draws from a uniform generator are never all equal in practice.
        assert len(set(draws)) > 1, f"{_DRAWS} unseeded draws were all identical: {draws!r}"
    first, second = (o.get("seeded") for o in outputs)
    assert isinstance(first, float) and 0 <= first < 1, f"seeded $random gave {first!r}"
    assert first == second, (
        f"the same seed gave {first!r} in one execution and {second!r} in another"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
