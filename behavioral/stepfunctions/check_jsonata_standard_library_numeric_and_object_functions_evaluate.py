"""jsonata-standard-library-numeric-and-object-functions-evaluate."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-standard-library-numeric-and-object-functions-evaluate"
GROUP = "jsonata"
SERVICES = ['stepfunctions']

_SFN_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, statements=None):
    """An execution role for this check's state machine, with an optional inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-sfn-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_SFN_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="task", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="task"), "NoSuchEntity"))
    return arn


def _machine(ctx, definition, *, sm_type="EXPRESS", statements=None):
    """Create a state machine; a fresh role takes a few seconds before it may be assumed."""
    sfn = ctx.client("stepfunctions")
    role_arn = _role(ctx, statements)
    deadline = time.monotonic() + 90.0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-behav-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, type=sm_type,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
            time.sleep(5)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _sync(ctx, sm_arn, payload=None):
    """Run an EXPRESS machine synchronously and return the StartSyncExecution response."""
    sfn = ctx.client("stepfunctions")
    return sfn.start_sync_execution(stateMachineArn=sm_arn, input=json.dumps(payload or {}))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata 2.0.6 built-ins $average, $type, $spread, $sift, $shuffle, $formatNumber,
    $formatBase, $formatInteger and $parseInteger evaluate in a JSONata state.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    cases = [
        ("{% $average([1,2,3]) %}", 2),
        ("{% $type(1) %}", "number"),
        ("{% $spread({'a':1,'b':2}) %}", [{"a": 1}, {"b": 2}]),
        ("{% $sift({'a':1,'b':2}, function($v){$v>1}) %}", {"b": 2}),
        ("{% $count($shuffle([1,2,3])) %}", 3),
        ("{% $formatNumber(1234.5, '#,##0.00') %}", "1,234.50"),
        ("{% $formatBase(255, 16) %}", "ff"),
        ("{% $formatInteger(12, 'w') %}", "twelve"),
        ("{% $parseInteger('twelve', 'w') %}", 12),
    ]
    output = {f"r{i}": expr for i, (expr, _) in enumerate(cases)}
    definition = {"QueryLanguage": "JSONata", "StartAt": "P", "States": {"P": {"Type": "Pass", "Output": output, "End": True}}}
    resp = _sync(ctx, _machine(ctx, definition), None)
    assert resp["status"] == "SUCCEEDED", (
        f"every expression must evaluate, got {resp['status']!r} cause={resp.get('cause')!r}"
    )
    out = json.loads(resp["output"])
    for i, (expr, want) in enumerate(cases):
        assert out.get(f"r{i}") == want, f"{expr} must yield {want!r}, got {out.get(f'r{i}')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
