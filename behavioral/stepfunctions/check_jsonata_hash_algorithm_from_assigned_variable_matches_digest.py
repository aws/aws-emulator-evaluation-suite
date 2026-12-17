"""jsonata-hash-algorithm-from-assigned-variable-matches-digest."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-hash-algorithm-from-assigned-variable-matches-digest"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

# A deleted STANDARD machine can stay DELETING for minutes before it is gone.
_GONE_WAIT_S = 360.0

_ASSUMED_BY_SFN = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# The first state stores the algorithm name in a workflow variable; the second hashes with it.
_FLOW = {
    "QueryLanguage": "JSONata",
    "StartAt": "PickAlgorithm",
    "States": {
        "PickAlgorithm": {
            "Type": "Pass",
            "Assign": {"chosen": "{% $states.input.algorithm %}"},
            "Next": "Digest",
        },
        "Digest": {
            "Type": "Pass",
            "Output": {
                "digest": "{% $hash($states.input.text, $chosen) %}",
                "used": "{% $chosen %}",
            },
            "End": True,
        },
    },
}

_LOCAL = {"SHA-512": hashlib.sha512, "MD5": hashlib.md5}


def _not_found_ok(undo, *codes):
    """Cleanup wrapper: ``codes`` mean the resource is already gone; any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _delete_until_gone(sfn, arn: str) -> None:
    """Delete the machine and keep reading it until Step Functions no longer knows it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    end = time.monotonic() + _GONE_WAIT_S
    nap = 1.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"state machine still {status!r} {_GONE_WAIT_S} s after DeleteStateMachine")
        time.sleep(nap)
        nap = min(nap * 2, 15.0)


def _standard_flow(ctx, sfn) -> str:
    """Create the two-state STANDARD machine under a role without policies."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-hvar-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUMED_BY_SFN,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_not_found_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-hvar-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_FLOW), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM has not yet made the new role assumable by states.amazonaws.com.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _delete_until_gone(sfn, a))
    form = rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}"
    assert re.fullmatch(form, arn), f"CreateStateMachine returned a malformed ARN {arn!r}"
    return arn


def _complete(sfn, machine: str, body: dict) -> dict:
    """Run one execution with ``body`` to a terminal status and return DescribeExecution."""
    execution = sfn.start_execution(stateMachineArn=machine, input=json.dumps(body))["executionArn"]
    assert execution.split(":")[5] == "execution", f"StartExecution returned {execution!r}"
    quit_at = time.monotonic() + 90.0
    while True:
        info = sfn.describe_execution(executionArn=execution)
        if info["status"] != "RUNNING":
            return info
        if time.monotonic() > quit_at:
            raise AssertionError(f"execution with {body!r} still RUNNING after 90 s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$hash whose algorithm comes from a workflow variable an earlier state assigned returns the
    digest that algorithm gives for the text, so each execution's own choice decides the hash.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/workflow-variables.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _standard_flow(ctx, sfn)

    for algorithm, local_hash in _LOCAL.items():
        text = ctx.unique_name(f"invoice-{algorithm.lower()}-")
        done = _complete(sfn, machine, {"algorithm": algorithm, "text": text})
        assert done["status"] == "SUCCEEDED", (
            f"hashing with {algorithm} from a variable must succeed; status={done['status']!r} "
            f"error={done.get('error')!r} cause={done.get('cause')!r}"
        )
        want = {"digest": local_hash(text.encode("utf-8")).hexdigest(), "used": algorithm}
        got = json.loads(done["output"])
        assert got == want, f"{algorithm} via the variable produced {got!r}, expected {want!r}"

        events = sfn.get_execution_history(
            executionArn=done["executionArn"], maxResults=50,
        )["events"]
        exits = {
            e["stateExitedEventDetails"]["name"]: e["stateExitedEventDetails"]
            for e in events if e["type"] == "PassStateExited"
        }
        assert sorted(exits) == ["Digest", "PickAlgorithm"], (
            f"expected both Pass states to exit, history exits were {sorted(exits)!r}"
        )
        assigned = exits["PickAlgorithm"].get("assignedVariables")
        assert assigned == {"chosen": json.dumps(algorithm)}, (
            f"the first state's assignedVariables were {assigned!r}, expected chosen={algorithm!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
