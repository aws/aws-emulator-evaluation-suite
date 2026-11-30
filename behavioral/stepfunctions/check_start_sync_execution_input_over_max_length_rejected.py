"""start-sync-execution-input-over-max-length-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-sync-execution-input-over-max-length-rejected"
GROUP = "validation"
SERVICES = ["stepfunctions"]

_INPUT_MAX = 262144
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_ECHO = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {answer!r}")


def _express_machine(sfn, name, role_arn):
    """Create the EXPRESS machine, retrying only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_ECHO),
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            # IAM propagation: a just-created role is not assumable at once.
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _json_string_of(size):
    """A JSON string document whose UTF-8 encoding is exactly ``size`` bytes."""
    doc = '"' + "x" * (size - 2) + '"'
    assert len(doc.encode("utf-8")) == size, f"built {len(doc)} bytes, wanted {size}"
    return doc


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A synchronous Express execution runs an input of exactly 262144 bytes and returns it,
    while one byte more is refused before any execution starts.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfnsync-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = ctx.unique_name("sim2real-sfnsync-")
    sm_arn = _express_machine(sfn, machine, role_arn)
    ctx.on_cleanup(
        _gone_ok(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn), "StateMachineDoesNotExist")
    )

    at_limit = _json_string_of(_INPUT_MAX)
    ok = sfn.start_sync_execution(stateMachineArn=sm_arn, input=at_limit)
    assert ok["status"] == "SUCCEEDED", (
        f"an input of {_INPUT_MAX} bytes ended {ok['status']!r} "
        f"({ok.get('error')!r}: {ok.get('cause')!r}), expected SUCCEEDED"
    )
    assert ok.get("output") == at_limit, (
        f"the Pass state returned {len(ok.get('output') or '')} bytes, "
        f"expected the {_INPUT_MAX}-byte input unchanged"
    )

    over = _json_string_of(_INPUT_MAX + 1)
    got = _refusal(lambda: sfn.start_sync_execution(stateMachineArn=sm_arn, input=over))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'input' failed to satisfy constraint: "
        f"Member must have size less than or equal to {_INPUT_MAX} bytes in UTF-8 encoding",
    )
    assert got == want, f"an input of {_INPUT_MAX + 1} bytes was refused with {got!r}, expected {want!r}"

    small = sfn.start_sync_execution(stateMachineArn=sm_arn, input='{"n": 1}')
    assert small["status"] == "SUCCEEDED" and json.loads(small["output"]) == {"n": 1}, (
        f"the machine stopped running after the refusal: {small['status']!r} {small.get('output')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
