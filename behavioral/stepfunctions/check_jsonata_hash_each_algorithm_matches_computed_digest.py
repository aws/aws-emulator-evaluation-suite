"""jsonata-hash-each-algorithm-matches-computed-digest."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-hash-each-algorithm-matches-computed-digest"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 420.0

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_TEXT = "Invoice 7741 approved for shipment"
_ALGORITHMS = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256", "SHA-384": "sha384",
               "SHA-512": "sha512"}
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Digests",
    "States": {
        "Digests": {
            "Type": "Pass",
            "Output": {alg: "{% $hash($states.input.text, '" + alg + "') %}" for alg in _ALGORITHMS},
            "End": True,
        },
    },
}


def _gone_ok(undo, *missing):
    """Run ``undo``; only the named not-found codes count as already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drop_machine(sfn, arn: str, deadline_s: float = _DELETE_WAIT_S) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    # A STANDARD machine stays DELETING for minutes; back off so the wait costs few reads.
    deadline = time.monotonic() + deadline_s
    pause = 2.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} {deadline_s} s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _standard_machine(ctx, sfn, definition: dict) -> str:
    """A STANDARD machine on a fresh role, retried while the role propagates."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-hsh-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-hsh-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by states.amazonaws.com for a few seconds.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
    return arn


def _finish(sfn, machine: str, payload: dict) -> dict:
    """Start an execution with ``payload`` and poll DescribeExecution to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + 90
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 90 s for input {payload!r}")
        time.sleep(1)


def _exited_output(sfn, execution_arn: str) -> dict:
    """The output the Pass state recorded in the execution history as it exited."""
    events = sfn.get_execution_history(executionArn=execution_arn, maxResults=100)["events"]
    exits = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
    assert len(exits) == 1, f"expected one PassStateExited event, history had {len(exits)}"
    return json.loads(exits[0]["output"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$hash returns the lowercase hex digest of its source for each documented algorithm (MD5,
    SHA-1, SHA-256, SHA-384, SHA-512), in the execution output and in its history.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _standard_machine(ctx, sfn, _DEFINITION)

    done = _finish(sfn, machine, {"text": _TEXT})
    assert done["status"] == "SUCCEEDED", (
        f"every $hash call must evaluate; status={done['status']!r} error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    want = {alg: hashlib.new(name, _TEXT.encode("utf-8")).hexdigest()
            for alg, name in _ALGORITHMS.items()}
    out = json.loads(done["output"])
    for alg, digest in want.items():
        assert out.get(alg) == digest, f"$hash(text, {alg!r}) gave {out.get(alg)!r}, want {digest!r}"
    assert set(out) == set(want), f"output keys were {sorted(out)!r}"

    recorded = _exited_output(sfn, done["executionArn"])
    assert recorded == out, f"history output {recorded!r} differs from execution output {out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
