"""jsonata-base64-encode-decode-round-trips-utf8-text."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-base64-encode-decode-round-trips-utf8-text"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_ENDED = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Codec",
    "States": {
        "Codec": {
            "Type": "Pass",
            "Output": {
                "encoded": "{% $states.input.texts.$base64encode($) %}",
                "decoded": "{% $states.input.blobs.$base64decode($) %}",
                "round": "{% $states.input.texts.$base64decode($base64encode($)) %}",
            },
            "End": True,
        },
    },
}
# ASCII, a padding-free length, Latin-1, a dash, CJK and an astral-plane emoji.
_TEXTS = ["ledger", "abc", "naïve", "east – west", "東京駅", "launch 🚀 now"]

def _budget(ctx, ceiling: float, reserve: float = 20.0) -> float:
    """``ceiling`` seconds, or less when the runner has less left (never under 10 s)."""
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - reserve))


def _drop_role(iam, name: str):
    def undo() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    return undo


def _retire(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine, then read it until Step Functions reports it does not exist.

    A STANDARD machine can stay readable for minutes after its delete; its role must outlive it.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"machine still readable {budget_s:.0f}s after DeleteStateMachine")
        time.sleep(2)


def _build(ctx, iam, sfn) -> str:
    role = ctx.unique_name("sim2real-jb64-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_STATES_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop_role(iam, role))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-jb64-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions may not yet be able to assume a role IAM has only just created.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _retire(sfn, a, _budget(ctx, 360.0, 5.0)))
    return arn


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    stop = time.monotonic() + _budget(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] in _ENDED:
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution of {payload!r} still {desc['status']!r}")
        time.sleep(1)


def _events(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [event for page in pages for event in page["events"]]



@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $base64encode encodes a string's UTF-8 bytes as padded base64 and $base64decode reads
    them back as UTF-8, so both round-trip multi-byte and astral-plane text in a JSONata state.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    machine = _build(ctx, iam, sfn)

    blobs = [base64.b64encode(t.encode("utf-8")).decode("ascii") for t in reversed(_TEXTS)]
    desc = _execute(ctx, sfn, machine, {"texts": _TEXTS, "blobs": blobs})
    assert desc["status"] == "SUCCEEDED", (
        f"the codec execution ended {desc['status']!r}: {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    want = [base64.b64encode(t.encode("utf-8")).decode("ascii") for t in _TEXTS]
    assert out.get("encoded") == want, f"$base64encode gave {out.get('encoded')!r}, expected {want!r}"
    assert out.get("decoded") == list(reversed(_TEXTS)), (
        f"$base64decode gave {out.get('decoded')!r}, expected {list(reversed(_TEXTS))!r}"
    )
    assert out.get("round") == _TEXTS, f"decode(encode(x)) gave {out.get('round')!r}"

    exits = [e["stateExitedEventDetails"] for e in _events(sfn, desc["executionArn"])
             if e["type"] == "PassStateExited"]
    assert [x["name"] for x in exits] == ["Codec"], f"Pass state exits: {exits!r}"
    assert json.loads(exits[0]["output"]) == out, (
        f"the state's recorded output {exits[0]['output']!r} differs from the execution output"
    )

    _retire(sfn, machine, _budget(ctx, 360.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
