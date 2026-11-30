"""jsonata-to-millis-converts-iso-8601-timestamps."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-to-millis-converts-iso-8601-timestamps"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _allow(ctx, cap: float) -> float:
    """How long a wait may run: the budget left less a margin, never under a floor."""
    left = ctx.time_left()
    return max(20.0, min(cap, (left if left is not None else cap) - 30.0))


def _retire_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and read it until the service reports it does not exist."""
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
            raise AssertionError(f"state machine still described {budget_s:.0f}s after delete")
        time.sleep(2)


def _free_role(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only once no machine that uses it is still described, deleting or not."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("role kept: a state machine that uses it has not finished deleting")
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _epoch_ms(text: str) -> int:
    """Milliseconds since the Unix epoch of an ISO 8601 timestamp; a bare date is UTC midnight."""
    moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=dt.timezone.utc)
    epoch = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    return (moment - epoch) // dt.timedelta(milliseconds=1)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$toMillis turns ISO 8601 timestamps (UTC, offset, date only, the live clock) into epoch
    milliseconds, and $fromMillis of the result gives the UTC instant back.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-ms-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda r=role, m=machines: _free_role(iam, sfn, r, m))

    now = dt.datetime.now(dt.timezone.utc)
    stamps = {
        "utc": "2017-11-07T15:07:54.972Z",
        "offset": "2020-04-13T10:30:00+02:00",
        "date_only": "2020-04-13",
        "first_ms": "1970-01-01T00:00:00.001Z",
        "live": now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z",
    }
    output = {k: "{% $toMillis($states.input." + k + ") %}" for k in stamps}
    output["live_back"] = "{% $fromMillis($toMillis($states.input.live)) %}"
    output["offset_back"] = "{% $fromMillis($toMillis($states.input.offset)) %}"
    definition = {
        "QueryLanguage": "JSONata", "StartAt": "Convert",
        "States": {"Convert": {"Type": "Pass", "Output": output, "End": True}},
    }
    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-ms-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Until IAM propagates the new role, Step Functions cannot assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(sm_arn)
    ctx.on_cleanup(_teardown(
        lambda a=sm_arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))

    ex_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(stamps))["executionArn"]
    stop = time.monotonic() + _allow(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > stop:
            raise AssertionError("execution still RUNNING at the deadline")
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    for key, text in stamps.items():
        want = _epoch_ms(text)
        assert out.get(key) == want, f"$toMillis({text!r}) gave {out.get(key)!r}, expected {want}"
        assert isinstance(out[key], int), f"$toMillis({text!r}) is not an integer: {out[key]!r}"
    assert out["live_back"] == stamps["live"], (
        f"$fromMillis($toMillis({stamps['live']!r})) gave {out['live_back']!r}"
    )
    assert out["offset_back"] == "2020-04-13T08:30:00.000Z", (
        f"$fromMillis of the +02:00 instant gave {out['offset_back']!r}, expected its UTC form"
    )

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=ex_arn)
    exits = [e["stateExitedEventDetails"] for page in pages for e in page["events"]
             if e["type"] == "PassStateExited"]
    assert [x["name"] for x in exits] == ["Convert"], f"Pass exits in history: {exits!r}"
    assert json.loads(exits[0]["output"]) == out, (
        f"the state's recorded output {exits[0]['output']!r} differs from the execution output"
    )
    # The machine must be gone before cleanup may delete the role it was created with.
    _retire_machine(sfn, sm_arn, _allow(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
