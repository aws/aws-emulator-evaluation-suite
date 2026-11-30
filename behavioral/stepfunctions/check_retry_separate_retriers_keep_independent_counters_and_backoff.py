"""retry-separate-retriers-keep-independent-counters-and-backoff."""
from __future__ import annotations

import json
import threading
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-separate-retriers-keep-independent-counters-and-backoff"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

# Errors raised in order; "Timeout" recurs at position 3 and must back off from ITS OWN
# prior count (2nd use -> IntervalSeconds*BackoffRate^1), not from the overall attempt index,
# while interleaved with a second, differently-named Retrier that keeps its own count too.
# wait #4 is IntervalSeconds=5 * BackoffRate=1.5^1 = 7.5s in exact arithmetic, but the
# service truncates the fractional second, so it is observed at 7.0s, not 7.5s.
_SCRIPT = ("Timeout", "TaskFailed", "Timeout", "TaskFailed2", "TaskFailed3")
_TIMEOUT_INTERVAL_S = 5
_TIMEOUT_RATE = 2.0
_FAILED_INTERVAL_S = 5
_FAILED_RATE = 1.5
_EXPECTED_WAITS = [5.0, 5.0, 10.0, 7.0]
_WAIT_SLACK_S = [5.0, 5.0, 5.0, 0.5]  # wait #4's window ends at the unrounded 7.5s


# timing:real-time — workflow: 5 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """Each Retrier counts its own attempts and backs off on its own schedule, independent
    of how many attempts other Retriers absorbed in between.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    role_arn = _create_sfn_role(ctx)
    activity_arn = _create_activity(ctx)
    sm_arn = _create_state_machine(ctx, role_arn, _definition(activity_arn))

    worker = _ScriptedWorker(ctx, activity_arn, _SCRIPT)
    worker.start()
    ctx.on_cleanup(worker.stop)

    exec_arn = _start(ctx, sm_arn)
    desc = _wait_terminal(ctx, exec_arn, timeout_s=120.0)
    worker.stop()

    assert desc["status"] == "FAILED", (
        "TaskFailed3 matches none of the two Retriers, so the execution must FAIL "
        f"there with no further retry; got {desc['status']} error={desc.get('error')!r}"
    )
    assert desc.get("error") == "TaskFailed3", (
        f"the surviving error must be the last, unmatched one; got {desc.get('error')!r}"
    )
    assert desc.get("cause") == "sim2real-5", (
        f"the surviving cause must be the one the final SendTaskFailure carried; "
        f"got {desc.get('cause')!r}"
    )

    events = _history(ctx, exec_arn)
    scheduled = [e for e in events if e["type"] == "ActivityScheduled"]
    assert len(scheduled) == len(_SCRIPT), (
        f"all {len(_SCRIPT)} scripted errors must each run exactly once (the Timeout "
        f"Retrier's MaxAttempts=2 covers its 2 non-consecutive uses, the TaskFailed/"
        f"TaskFailed2 Retrier's MaxAttempts=2 covers its own 2 uses, and TaskFailed3 "
        f"matches nothing so execution stops there); got {len(scheduled)} ActivityScheduled "
        f"events"
    )

    waits = _attempt_gaps(events)
    assert len(waits) == len(_EXPECTED_WAITS), (
        f"there must be exactly {len(_EXPECTED_WAITS)} waits between the "
        f"{len(_SCRIPT)} attempts; measured {len(waits)}: {waits}"
    )
    for i, (observed, expected, slack) in enumerate(zip(waits, _EXPECTED_WAITS, _WAIT_SLACK_S)):
        assert expected <= observed < expected + slack, (
            f"wait #{i + 1} (before raising {_SCRIPT[i + 1]!r}) must come from that error's "
            f"OWN Retrier at ITS OWN attempt count, independent of the other Retrier that "
            f"ran in between, and (wait #4) truncated to whole seconds rather than reaching "
            f"the unrounded 7.5s; expected [{expected}, {expected + slack}), observed "
            f"{observed:.2f}s. All measured waits: {[round(w, 2) for w in waits]}"
        )

    # The decisive assertion: the Timeout Retrier's 2nd use (wait #3, before the 4th attempt)
    # must reflect ITS OWN 2nd attempt (IntervalSeconds*BackoffRate^1=10s), not the 4th overall
    # attempt a cumulative counter would compute (which would be far larger or reset to 5s):
    # it is at least half-way between a reset (ratio 1) and its own backoff (ratio BackoffRate).
    assert waits[2] >= waits[0] * (1 + _TIMEOUT_RATE) / 2, (
        f"the Timeout Retrier's second use must back off from its first (observed "
        f"{waits[0]:.2f}s then {waits[2]:.2f}s), not reset to the same wait each time a "
        f"different Retrier intervened"
    )


class _ScriptedWorker:
    """Fails every GetActivityTask with the next scripted error name, then repeats the
    last one so an engine that schedules more attempts than expected is observable."""

    def __init__(self, ctx, activity_arn: str, script) -> None:
        self._sfn = ctx.client("stepfunctions")
        self._activity_arn = activity_arn
        self._worker_name = ctx.unique_name("sim2real-behav-sfnretry-worker-")
        self._script = list(script)
        self._calls = 0
        self._stop_event = threading.Event()
        self._error: BaseException | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "_ScriptedWorker":
        self._thread.start()
        return self

    def _run(self) -> None:
        try:
            while not self._stop_event.is_set():
                resp = self._sfn.get_activity_task(
                    activityArn=self._activity_arn, workerName=self._worker_name
                )
                token = resp.get("taskToken")
                if not token:
                    continue
                self._calls += 1
                index = min(self._calls, len(self._script)) - 1
                self._sfn.send_task_failure(
                    taskToken=token,
                    error=self._script[index],
                    cause=f"sim2real-{index + 1}",
                )
        except ClientError as exc:
            if not self._stop_event.is_set():
                self._error = exc

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=5.0)
        error, self._error = self._error, None
        if error is not None:
            raise error


_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _definition(activity_arn: str) -> str:
    return json.dumps(
        {
            "Comment": "two separate retriers, each tracking its own attempt count",
            "StartAt": "Attempt",
            "States": {
                "Attempt": {
                    "Type": "Task",
                    "Resource": activity_arn,
                    "Retry": [
                        {
                            "ErrorEquals": ["Timeout"],
                            "IntervalSeconds": _TIMEOUT_INTERVAL_S,
                            "MaxAttempts": 2,
                            "BackoffRate": _TIMEOUT_RATE,
                        },
                        {
                            "ErrorEquals": ["TaskFailed", "TaskFailed2"],
                            "IntervalSeconds": _FAILED_INTERVAL_S,
                            "MaxAttempts": 2,
                            "BackoffRate": _FAILED_RATE,
                        },
                    ],
                    "End": True,
                }
            },
        }
    )


def _attempt_gaps(events: list[dict]) -> list[float]:
    """Seconds between each attempt's failure and the next attempt's scheduling."""
    ordered = sorted(events, key=lambda e: e["id"])
    gaps: list[float] = []
    pending_fail = None
    for event in ordered:
        if event["type"] == "ActivityFailed":
            pending_fail = event
        elif event["type"] == "ActivityScheduled" and pending_fail is not None:
            gaps.append((event["timestamp"] - pending_fail["timestamp"]).total_seconds())
            pending_fail = None
    return gaps


def _create_sfn_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-sfnretry-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_TRUST,
        Path="/sim2real/",
        Description="sim2real-behav sfn independent retriers check role",
        Tags=[{"Key": "sim2real", "Value": "1"}, {"Key": "sim2real-check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    return arn


def _create_activity(ctx) -> str:
    sfn = ctx.client("stepfunctions")
    arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-behav-sfnretry-act-"),
        tags=[
            {"key": "sim2real", "value": "1"},
            {"key": "sim2real-check", "value": CHECK},
        ],
    )["activityArn"]
    ctx.on_cleanup(lambda: sfn.delete_activity(activityArn=arn))
    return arn


def _create_state_machine(ctx, role_arn: str, definition: str) -> str:
    """CreateStateMachine, bounded-retrying the AccessDeniedException raised while the
    freshly created role's trust policy propagates."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-behav-sfnretry-")
    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                tags=[
                    {"key": "sim2real", "value": "1"},
                    {"key": "sim2real-check", "value": CHECK},
                ],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(2.0)
            continue
        ctx.on_cleanup(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a))
        return arn
    raise AssertionError(f"CreateStateMachine still AccessDenied 120s after the role was created: {last!r}")


def _stop_if_running(sfn, exec_arn: str) -> None:
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn, error="sim2real.cleanup")


def _start(ctx, sm_arn: str) -> str:
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, input=json.dumps({"probe": CHECK})
    )["executionArn"]
    ctx.on_cleanup(lambda: _stop_if_running(sfn, exec_arn))
    return exec_arn


def _wait_terminal(ctx, exec_arn: str, *, timeout_s: float) -> dict:
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = sfn.describe_execution(executionArn=exec_arn)
        if last["status"] != "RUNNING":
            return last
        time.sleep(2.0)
    raise AssertionError(f"execution {exec_arn} still RUNNING after {timeout_s}s; last={last!r}")


def _history(ctx, exec_arn: str) -> list[dict]:
    sfn = ctx.client("stepfunctions")
    events: list[dict] = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return events


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
