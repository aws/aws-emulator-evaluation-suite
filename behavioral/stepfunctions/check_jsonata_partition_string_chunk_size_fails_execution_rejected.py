"""jsonata-partition-string-chunk-size-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-partition-string-chunk-size-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_GROUPING = "$partition($states.input.tickets, $states.input.batch)"
_SFN_PRINCIPAL_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _cleanup_for(action, not_there):
    """Run ``action`` at teardown; any error but ``not_there`` propagates."""
    def go() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_there:
                raise
    return go


def _grouping_machine(ctx):
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    rname = ctx.unique_name("sim2real-strbatch-role-")
    rarn = iam.create_role(RoleName=rname, AssumeRolePolicyDocument=_SFN_PRINCIPAL_TRUST,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_for(lambda n=rname: iam.delete_role(RoleName=n), "NoSuchEntity"))
    asl = {"QueryLanguage": "JSONata", "StartAt": "Group", "States": {"Group": {
        "Type": "Pass", "Output": "{% " + _GROUPING + " %}", "End": True}}}
    for i in range(10):
        try:
            sm = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-strbatch-"), definition=json.dumps(asl),
                roleArn=rarn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Retried only while the freshly created role is not yet assumable.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or i == 9:
                raise
            time.sleep(2)
    ctx.on_cleanup(_cleanup_for(lambda a=sm: sfn.delete_state_machine(stateMachineArn=a),
                                "StateMachineDoesNotExist"))
    return sm


def _final(ctx, sm, body):
    sfn = ctx.client("stepfunctions")
    ex = sfn.start_execution(stateMachineArn=sm, input=json.dumps(body))["executionArn"]
    left = ctx.time_left()
    allowed = 90.0 if left is None else max(15.0, min(90.0, left - 30))
    give_up = time.monotonic() + allowed
    while True:
        d = sfn.describe_execution(executionArn=ex)
        if d["status"] != "RUNNING":
            return ex, d
        if time.monotonic() > give_up:
            raise AssertionError(f"execution stayed RUNNING beyond {allowed:.0f}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$partition given its chunk size as the string "2" fails the execution with a signature
    error on argument 2, while the number 2 from the same field chunks the array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    tickets = ["t-1", "t-2", "t-3"]
    sm = _grouping_machine(ctx)

    _, ok = _final(ctx, sm, {"tickets": tickets, "batch": 2})
    assert ok["status"] == "SUCCEEDED", (
        f"a numeric size must evaluate; status={ok['status']!r} cause={ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == [["t-1", "t-2"], ["t-3"]], (
        f"size 2 grouped {tickets!r} as {ok['output']!r}"
    )

    ex, bad = _final(ctx, sm, {"tickets": tickets, "batch": "2"})
    want = (
        "States.QueryEvaluationError",
        "An error occurred while executing the state 'Group' (entered at the event id #2). "
        f"The JSONata expression '{_GROUPING}' specified for the field 'Output' threw an error "
        'during evaluation. T0410: Argument 2 of function "partition" does not match function '
        "signature",
    )
    assert bad["status"] == "FAILED", f"a string size must fail the run, got {bad['status']!r}"
    assert (bad.get("error"), bad.get("cause")) == want, (
        f"string size: error={bad.get('error')!r} cause={bad.get('cause')!r}"
    )
    assert bad.get("output") is None, f"a failed grouping left output {bad.get('output')!r}"
    events = [e for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=ex) for e in page["events"]]
    failures = [(e["executionFailedEventDetails"].get("error"),
                 e["executionFailedEventDetails"].get("cause"))
                for e in events if e["type"] == "ExecutionFailed"]
    assert failures == [want], f"history records the failure as {failures!r}"
    assert not any(e["type"] == "PassStateExited" for e in events), (
        f"the Group state exited despite the error: {[e['type'] for e in events]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
