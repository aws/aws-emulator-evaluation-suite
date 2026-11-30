"""start-execution-input-limit-counts-utf8-bytes-multibyte-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-input-limit-counts-utf8-bytes-multibyte-rejected"
GROUP = "payload-limits"
SERVICES = ["stepfunctions", "iam"]

_LIMIT = 262144
_EURO = "€"  # three bytes in UTF-8, one character
_ARN_IN_MESSAGE = re.compile(
    r"arn:aws[a-z-]*:states:[a-z0-9-]+:[0-9]{12}:(execution|stateMachine):[A-Za-z0-9_:-]+"
)

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_FLOW = json.dumps({
    "StartAt": "Hold",
    "States": {"Hold": {"Type": "Pass", "End": True}},
})


def _multibyte_input(size_bytes: int) -> str:
    """A JSON document of ``size_bytes`` UTF-8 bytes made almost entirely of three-byte chars."""
    shell = len(json.dumps({"text": ""}, ensure_ascii=False).encode("utf-8"))
    euros, ascii_tail = divmod(size_bytes - shell, 3)
    doc = json.dumps({"text": _EURO * euros + "a" * ascii_tail}, ensure_ascii=False)
    assert len(doc.encode("utf-8")) == size_bytes, (
        f"built {len(doc.encode('utf-8'))!r} bytes, wanted {size_bytes!r}"
    )
    return doc


def _rejection(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; raises itself if the call succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {answer!r}")


def _templated(answer: tuple[str, str]) -> tuple[str, str]:
    """The (code, message) pair with any embedded Step Functions ARN shown as its resource kind."""
    return answer[0], _ARN_IN_MESSAGE.sub(lambda hit: f"<{hit.group(1)}-arn>", answer[1])


def _swallow_gone(delete, *gone_codes: str):
    def _run() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _make_machine(sfn, name: str, role_arn: str) -> str:
    """Create the state machine, backing off while IAM has not yet propagated the new role."""
    wait = 1.0
    for attempt in range(10):
        try:
            resp = sfn.create_state_machine(
                name=name, definition=_FLOW, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return resp["stateMachineArn"]
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
        time.sleep(wait)
        wait = min(2 * wait, 8.0)
    raise AssertionError("unreachable")


def _remove_machine(sfn, arn: str, budget_s: float = 50.0) -> None:
    """DeleteStateMachine, then read until it reports not found before the role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    until = time.monotonic() + budget_s
    gap = 2.0
    while time.monotonic() < until:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(gap)
        gap = min(2 * gap, 15.0)
    raise AssertionError(f"the state machine did not disappear within {budget_s!r} s of its delete")


def _finished(ctx, sfn, arn: str) -> dict:
    """DescribeExecution polled until the status is no longer RUNNING."""
    until = time.monotonic() + min(120.0, ctx.time_left())
    while True:
        out = sfn.describe_execution(executionArn=arn)
        if out["status"] != "RUNNING":
            return out
        if time.monotonic() > until:
            raise AssertionError(f"execution had not finished by the deadline: {out['status']!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartExecution measures its input in UTF-8 bytes, not characters: about 87,000 three-byte
    characters filling 262144 bytes run unchanged, and one more byte is refused.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-sfn-utf8-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME,
        Description="sim2real utf-8 input limit execution role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_gone(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    machine = ctx.unique_name("sim2real-behav-sfn-utf8-")
    machine_arn = _make_machine(sfn, machine, role_arn)
    ctx.on_cleanup(lambda a=machine_arn: _remove_machine(sfn, a))

    full = _multibyte_input(_LIMIT)
    assert len(full) < _LIMIT // 2, f"the at-limit input is {len(full)!r} characters long"

    # Legal neighbour: the same characters at exactly the byte limit run and come back intact.
    ok = sfn.start_execution(stateMachineArn=machine_arn, input=full)["executionArn"]
    done = _finished(ctx, sfn, ok)
    assert done["status"] == "SUCCEEDED", (
        f"the multibyte at-limit execution ended {done['status']!r}: {done.get('error')!r}"
    )
    assert json.loads(done["output"]) == json.loads(full), (
        f"the Pass state output differs from the input it was given: {done['output'][:120]!r}"
    )

    # Far fewer characters than the limit, but one byte over it.
    refused_name = ctx.unique_name("utf8-over-")
    over = _multibyte_input(_LIMIT + 1)
    got = _rejection(lambda: sfn.start_execution(
        stateMachineArn=machine_arn, name=refused_name, input=over,
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'input' failed to satisfy constraint: "
        f"Member must have size less than or equal to {_LIMIT} bytes in UTF-8 encoding",
    ), f"a {len(over)!r}-character, {_LIMIT + 1!r}-byte input answered {got!r}"

    refused_arn = ok.rsplit(":", 1)[0] + ":" + refused_name
    absent = _templated(_rejection(lambda: sfn.describe_execution(executionArn=refused_arn)))
    assert absent == ("ExecutionDoesNotExist", "Execution Does Not Exist: '<execution-arn>'"), (
        f"DescribeExecution of the refused name answered {absent!r}"
    )

    # Removed within the check's own budget, so cleanup has only the role left to delete.
    _remove_machine(sfn, machine_arn, budget_s=min(600.0, ctx.time_left()))
    after = _templated(
        _rejection(lambda: sfn.describe_state_machine(stateMachineArn=machine_arn))
    )
    assert after == (
        "StateMachineDoesNotExist", "State Machine Does Not Exist: '<stateMachine-arn>'"
    ), f"DescribeStateMachine of the deleted machine answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
