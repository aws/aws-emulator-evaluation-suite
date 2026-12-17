"""jsonata-partition-zero-chunk-size-yields-undefined-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-partition-zero-chunk-size-yields-undefined-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_SPLIT = "$partition($states.input.ids, $states.input.per)"
_PROBE = "$exists($partition($states.input.ids, $states.input.per))"
_TRUST_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_TERMINAL = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})


def _delete_quietly_if_gone(delete, gone):
    def perform() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise
    return perform


def _workflow(ctx, iam, sfn, role_arn, output):
    """A STANDARD machine with one JSONata Pass state named Split producing ``output``."""
    body = json.dumps({"QueryLanguage": "JSONata", "StartAt": "Split", "States": {"Split": {
        "Type": "Pass", "Output": output, "End": True}}})
    tries = 0
    while True:
        tries += 1
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-zerochunk-"), definition=body, roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The role is assumable by the service only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or tries >= 10:
                raise
            time.sleep(2)
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))
    return arn


def _outcome(ctx, sfn, arn, data):
    ex = sfn.start_execution(stateMachineArn=arn, input=json.dumps(data))["executionArn"]
    left = ctx.time_left()
    span = 90.0 if left is None else max(15.0, min(90.0, left - 30))
    end = time.monotonic() + span
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"execution still {desc['status']!r} after {span:.0f}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$partition with chunk size 0, or 0.5 rounded down to 0, yields undefined rather than an
    error: $exists of it is false, and an Output field holding it fails the execution.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-zerochunk-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST_DOC,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda r=role: iam.delete_role(RoleName=r),
                                           "NoSuchEntity"))
    ids = [11, 12, 13, 14]
    split = _workflow(ctx, iam, sfn, role_arn, {"groups": "{% " + _SPLIT + " %}"})
    probe = _workflow(ctx, iam, sfn, role_arn, {"present": "{% " + _PROBE + " %}"})

    ok = _outcome(ctx, sfn, split, {"ids": ids, "per": 2})
    assert ok["status"] == "SUCCEEDED", (
        f"size 2 must evaluate; status={ok['status']!r} cause={ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == {"groups": [[11, 12], [13, 14]]}, (
        f"size 2 split {ids!r} as {ok['output']!r}"
    )

    for per in (0, 0.5):
        seen = _outcome(ctx, sfn, probe, {"ids": ids, "per": per})
        assert seen["status"] == "SUCCEEDED", (
            f"$exists over size {per!r} must evaluate; status={seen['status']!r} "
            f"cause={seen.get('cause')!r}"
        )
        assert json.loads(seen["output"]) == {"present": False}, (
            f"$exists($partition(ids, {per!r})) gave {seen['output']!r}, expected false"
        )

        bad = _outcome(ctx, sfn, split, {"ids": ids, "per": per})
        want_cause = (
            "An error occurred while executing the state 'Split' (entered at the event id #2). "
            f"The JSONata expression '{_SPLIT}' specified for the field 'Output/groups' returned "
            "nothing (undefined)."
        )
        assert (bad["status"], bad.get("error"), bad.get("cause")) == (
            "FAILED", "States.QueryEvaluationError", want_cause
        ), (
            f"size {per!r}: status={bad['status']!r} error={bad.get('error')!r} "
            f"cause={bad.get('cause')!r}"
        )
        assert bad.get("output") is None, f"size {per!r} left output {bad.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
