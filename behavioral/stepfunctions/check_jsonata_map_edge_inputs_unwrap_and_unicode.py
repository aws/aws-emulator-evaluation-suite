"""jsonata-map-edge-inputs-unwrap-and-unicode."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-map-edge-inputs-unwrap-and-unicode"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_TRUST = json.dumps({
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


def _create_workflow(ctx, definition):
    """Create a STANDARD workflow with its own role; retry only while the role propagates."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-mapedge-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_STATES_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-mapedge-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _execute(ctx, sm_arn, payload):
    """StartExecution, then read DescribeExecution until the run is no longer RUNNING."""
    sfn = ctx.client("stepfunctions")
    ex_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, f"execution did not finish in time: {desc!r}"
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$map over one element yields that element unwrapped, over no elements yields nothing,
    passes each index to a two-parameter lambda, and maps non-ASCII strings by code point.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    definition = {"QueryLanguage": "JSONata", "StartAt": "Edges", "States": {"Edges": {
        "Type": "Pass",
        "Output": {
            "single": "{% $map($states.input.single, function($v){ $v * 2 }) %}",
            "empty_exists": "{% $exists($map($states.input.none, function($v){ $v })) %}",
            "empty_count": "{% $count($map($states.input.none, function($v){ $v })) %}",
            "zero": "{% $map($states.input.zero, function($v){ $v }) %}",
            "scalar": "{% $map($states.input.scalar, function($v){ $v + 1 }) %}",
            "indexes": "{% $map($states.input.words, function($v, $i){ $i }) %}",
            "lengths": "{% $map($states.input.words, function($v){ $length($v) }) %}",
            "upper": "{% $map($states.input.words, $uppercase) %}",
        },
        "End": True,
    }}}
    payload = {"single": [21], "none": [], "zero": [0], "scalar": 4,
               "words": ["é", "日本語", "ß"]}
    desc = _execute(ctx, _create_workflow(ctx, definition), payload)
    assert desc["status"] == "SUCCEEDED", (
        f"$map over edge inputs must succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    want = {"single": 42, "empty_exists": False, "empty_count": 0, "zero": 0, "scalar": 5,
            "indexes": [0, 1, 2], "lengths": [1, 3, 1], "upper": ["É", "日本語", "SS"]}
    wrong = {k: out.get(k) for k in want if out.get(k) != want[k]}
    assert not wrong, f"$map edge results differ; got {wrong!r}, want {want!r}"
    assert set(out) == set(want), f"output keys must be exactly {sorted(want)!r}, got {sorted(out)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
