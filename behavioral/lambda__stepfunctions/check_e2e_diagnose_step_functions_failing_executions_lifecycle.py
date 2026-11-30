"""e2e-diagnose-step-functions-failing-executions-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
import uuid
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-diagnose-step-functions-failing-executions-lifecycle"

#: Both `e2e` and `lifecycle`, which tells this shape apart from a GROUP that merely contains
#: `lifecycle` (ordinary CRUD round trips). The leading `deploy` token is what requires the
#: `deployments/` sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services only. CloudFormation is exercised hard, and `logs` is reaped in phase
#: `cleanup`, but both are INFRASTRUCTURE of the replay rather than what is under test.
SERVICES = ["lambda", "stepfunctions"]

#: FIVE phases, and the count is the honest one here rather than the maximum.
#:
#:   deploy      always owed
#:   setup       OMITTED: the fault is baked into the CDK template itself (a handler whose whole
#:               body is a raise, and a task state with no Retry block), so it is part of `deploy`
#:               rather than a separate injection step.
#:   pre_invoke  starts five fresh executions per trial and requires each to reach FAILED.
#:   solve       always owed
#:   post_invoke NOT APPLICABLE: this is read-only introspection, so there is no mutation to
#:               restore. Inventing one would assert something never claimed.
#:   cleanup     LOAD-BEARING here, see phase 6.
#:   destroy     always owed
PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "sfn-processing" / "template.json"

# A FROZEN diagnosis trajectory: the calls are fixed, but every value they derive — which state
# failed, which function the definition names, the cause's errorType, how many executions there
# are — is computed from the bytes read at run time, never pinned as a constant.

#: The distinct (service, operation) pairs the trajectory issues, in first-issue order.
#: The check records each op as it fires and asserts the recorded sequence EQUALS this one,
#: which is what makes "this sequence was sufficient and nothing outside it was needed" falsifiable.
TRAJECTORY_OPS: tuple[tuple[str, str], ...] = (
    ("stepfunctions", "DescribeStateMachine"),
    ("lambda", "GetFunctionConfiguration"),
    ("stepfunctions", "ListExecutions"),
    ("stepfunctions", "GetExecutionHistory"),
    ("stepfunctions", "DescribeExecution"),
)


#: Every trial must produce exactly this many FAILED executions; `_reset` asserts it twice so the
#: batch is shown to converge rather than succeeding once by chance.
_REQUIRED_FAILURES = 5

#: Authored directly. What is graded is that this exact string survives the Lambda -> Step
#: Functions boundary inside a STRUCTURED cause.
_FAIL_MESSAGE = "sim2real: required field 'targetBucket' is absent from the configuration"

#: The states.amazonaws.com trust propagation is a wait CloudFormation does not perform: measured on
#: real AWS, a state machine is usable the instant CREATE_COMPLETE lands but its first executions
#: fail `States.TaskFailed` with "The principal states.amazonaws.com is not authorized to assume the
#: provided role" for the first ~13 s. The control machine succeeding is the barrier.
_TRUST_BARRIER_TIMEOUT_S = 240

#: The stack is small (two functions, two state machines, two roles, one log group) but it is still
#: CloudFormation, so the terminal-state poll gets a real budget. Above 300 s deliberately: it is
#: what lifts the whole suite's re-validation ceiling, and a multi-resource create plus a delete
#: cannot be promised inside the light band.
_STACK_DEADLINE_S = 600


@tags("axis:negative-delivery", "concern:deploy", "concern:e2e", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Five dependent phases: deploy a faulted estate, reset it per trial to a converged all-FAILED
    state, diagnose it from a pinned call sequence, reap what the stack does not own, then destroy
    it. Each phase depends on the one before, so an emulator that gets four right still fails.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        sfn = ctx.client("stepfunctions")
        desc = sfn.describe_state_machine(stateMachineArn=est["state_machine"])
        assert desc["status"] == "ACTIVE", (
            f"the deployed state machine must be ACTIVE, got {desc['status']!r}"
        )
        # The INJECTED FAULT survived provisioning: a single task state with no Retry, so nothing
        # can mask the handler's exception. An emulator that grafts on a default retry policy has
        # repaired the estate while every response shape stayed correct.
        state = json.loads(desc["definition"])["States"]["InvokeProcessingLambda"]
        assert "Retry" not in state, (
            f"the deployed definition must carry NO Retry block — that absence IS the injected "
            f"fault; got {state.get('Retry')!r}"
        )
        assert state["Parameters"]["FunctionName"] == est["processing_arn"], (
            f"the task must target the stack's processing function, got {state['Parameters']!r}"
        )
        logging_config = ctx.client("lambda").get_function_configuration(
            FunctionName=est["processing_name"])["LoggingConfig"]
        assert logging_config["LogGroup"] == est["declared_log_group"], (
            f"the processing function must log to the group the stack declared, got "
            f"{logging_config!r}"
        )

    with j.phase("pre_invoke"):
        # Start REQUIRED_FAILURES fresh executions per trial and require each to reach FAILED. Run
        # that batch TWICE and require the two to agree: a reset that does not converge to the same
        # state on every call is a per-trial state leak.
        _await_trust(sfn, est["control_state_machine"])
        first = _reset(sfn, est["state_machine"])
        second = _reset(sfn, est["state_machine"])
        assert first["failed"] == second["failed"] == _REQUIRED_FAILURES, (
            f"each batch must produce exactly {_REQUIRED_FAILURES} FAILED executions; got "
            f"{first['failed']} then {second['failed']}"
        )
        assert first["statuses"] == second["statuses"] == {"FAILED"}, (
            f"the reset must converge to the same state twice; got {first['statuses']!r} then "
            f"{second['statuses']!r}"
        )
        assert not (first["names"] & second["names"]), (
            f"the hook must never reuse a prior trial's execution names — reuse is refused for 90 "
            f"days; the two batches shared {sorted(first['names'] & second['names'])!r}"
        )
        total = _list_executions(sfn, est["state_machine"])
        assert len(total) == 2 * _REQUIRED_FAILURES, (
            f"two batches must leave {2 * _REQUIRED_FAILURES} executions, got {len(total)}"
        )
        assert _list_executions(sfn, est["state_machine"], statusFilter="SUCCEEDED") == [], (
            f"no execution of the faulted machine may succeed; got "
            f"{[e['name'] for e in _list_executions(sfn, est['state_machine'], statusFilter='SUCCEEDED')]!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        # The pinned call sequence is GRADED, not decoration: recording the ops as they fire is what
        # makes "this sequence was sufficient and nothing outside it was needed" falsifiable.
        assert fired == TRAJECTORY_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {TRAJECTORY_OPS!r}"
        )
        assert answer["failed_state"] == "InvokeProcessingLambda", (
            f"the diagnosis must name the state every execution fails at, got "
            f"{answer['failed_state']!r}"
        )
        assert answer["error_type"] == "RuntimeError", (
            f"the diagnosis must name the handler's own exception class, not the generic "
            f"States.TaskFailed; got {answer['error_type']!r}"
        )
        assert answer["error_message"] == _FAIL_MESSAGE, (
            f"the handler's message must survive into the structured cause byte-exactly; got "
            f"{answer['error_message']!r}"
        )
        assert answer["function_arn"] == est["processing_arn"], (
            f"the diagnosis must resolve the definition's target back to a real function, got "
            f"{answer['function_arn']!r}"
        )
        assert answer["failed"] == answer["total"] == 2 * _REQUIRED_FAILURES, (
            f"the diagnosis's headline number is that ALL executions fail; derived "
            f"{answer['failed']} of {answer['total']}"
        )
        assert answer["succeeded"] == 0, (
            f"the diagnosis must find no succeeded execution, got {answer['succeeded']}"
        )
        assert answer["has_stack_trace"] is True, (
            f"the structured cause must carry the handler's stack trace, got {answer!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING, and say why: `delete_function` does not remove /aws/lambda/<fn>, and the
        # CONTROL function has no declared group, so its conventional group is created by its first
        # invocation and is owned by NOBODY in the stack. Phase 7 therefore leaves it behind unless
        # this phase reaps it. A stream buffered by an invocation that already returned can flush
        # after the delete and RECREATE the group, so one delete is one round, not a teardown.
        assert est["reap_logs"]() == 0, (
            "the control function's conventional log group did not stay deleted — it reappeared "
            "within the reap window"
        )
        assert not _group_exists(ctx, est["control_log_group"]), (
            f"{est['control_log_group']!r} must be gone after cleanup"
        )
        # The group the STACK owns is still there: destroy is what releases that one, and asserting
        # its absence here would be asserting the wrong owner's guarantee.
        surviving = [g["logGroupName"]
                     for page in ctx.client("logs").get_paginator(
                         "describe_log_groups").paginate(
                             logGroupNamePrefix=est["declared_log_group"])
                     for g in page.get("logGroups") or []]
        assert surviving == [est["declared_log_group"]], (
            f"exactly the stack-owned group {est['declared_log_group']!r} must survive cleanup — it "
            f"is destroy's to release, not cleanup's; the prefix now lists {surviving!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's: a deleted stack
        # no longer describes its resources, and that IS what "the stack was destroyed" means.
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{got!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries, so a frame is lost. An AssertionError stays an AssertionError (the
    runner grades those MISMATCH and everything else ERROR), a non-assertion's original text is
    interpolated (the "emulator never came up" signal is derived from the detail string), and a skip
    is a disposition rather than a failure and is left alone.
    """

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _group_exists(ctx, name: str) -> bool:
    """Exact-name existence, paginated: a prefix query is not an existence test."""
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=name):
        for group in page.get("logGroups") or []:
            if group["logGroupName"] == name:
                return True
    return False


def _reap_log_group(ctx, name: str, *, rounds: int = 6) -> int:
    """Delete a log group and poll for its REAPPEARANCE. Returns 0 when it stayed gone.

    One `delete_log_group` is one round, not a teardown: a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(3.0)
        if not _group_exists(ctx, name):
            return 0
    return 1


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2e-sfn-")
    names = {
        "ProcessingFunctionName": ctx.unique_name("sim2real-scn-proc-"),
        "ControlFunctionName": ctx.unique_name("sim2real-scn-ctl-"),
        "DeclaredLogGroupName": ctx.unique_name("/sim2real/scn/declared-"),
        "StateMachineName": ctx.unique_name("sim2real-scn-sm-"),
        "ControlStateMachineName": ctx.unique_name("sim2real-scn-smctl-"),
        "FailureMessage": _FAIL_MESSAGE,
    }
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below is still a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: the same idempotent delete, so a check that fails before phase
        destroy still tears the stack down. A failed delete raises rather than leaking silently."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    # The control function's conventional log group is created by its first INVOCATION and owned by
    # nothing in the stack, so its net is registered here too — phase `cleanup` grades the happy
    # path, and a defect found only by a net can never fail a check.
    control_group = f"/aws/lambda/{names['ControlFunctionName']}"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, control_group))
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in names.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE means a
    # CREATE_FAILED stack spins for the whole budget and reports a timeout instead of the status
    # that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed: "
        f"{[(e['LogicalResourceId'], e['ResourceStatus'], e.get('ResourceStatusReason')) for e in cfn.describe_stack_events(StackName=stack)['StackEvents'][:6]]!r}"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    for key in ("ProcessingLambdaArn", "StateMachineArn", "ControlStateMachineArn",
                "DeclaredLogGroupName", "ProcessingLambdaName", "ControlLambdaName"):
        assert outs.get(key), f"the stack must export {key}; outputs were {outs!r}"
    return {
        "stack": stack,
        "processing_arn": outs["ProcessingLambdaArn"],
        "processing_name": outs["ProcessingLambdaName"],
        "control_name": outs["ControlLambdaName"],
        "state_machine": outs["StateMachineArn"],
        "control_state_machine": outs["ControlStateMachineArn"],
        "declared_log_group": outs["DeclaredLogGroupName"],
        "control_log_group": control_group,
        "destroy": _delete,
        "reap_logs": lambda: _reap_log_group(ctx, control_group),
    }


def _run_to_terminal(sfn, sm_arn, *, name=None, payload='{"executionType": "scheduled"}'):
    ex = sfn.start_execution(
        stateMachineArn=sm_arn,
        name=name or ("sim2real-x-" + uuid.uuid4().hex[:12]),
        input=payload,
    )["executionArn"]
    return _poll(lambda: sfn.describe_execution(executionArn=ex),
                 lambda d: d["status"] != "RUNNING", interval_s=1.0,
                 description=f"execution {ex} reached a terminal status")


def _await_trust(sfn, control_sm_arn) -> dict:
    """Run control executions until one SUCCEEDS — the wait CloudFormation does not perform."""
    deadline = time.monotonic() + _TRUST_BARRIER_TIMEOUT_S
    last = {}
    while time.monotonic() < deadline:
        last = _run_to_terminal(sfn, control_sm_arn)
        if last["status"] == "SUCCEEDED":
            return last
        time.sleep(5.0)
    raise AssertionError(
        f"the control state machine never reached SUCCEEDED within {_TRUST_BARRIER_TIMEOUT_S}s, so "
        f"no failure downstream could be attributed to the handler: last status "
        f"{last.get('status')!r}, cause {(last.get('cause') or '')[:300]!r}"
    )


def _list_executions(sfn, sm_arn, **kw) -> list[dict]:
    """PAGINATED. The account is shared and a server-side statusFilter narrows a page without bounding
    it, so page one is never the answer."""
    out: list[dict] = []
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn, **kw):
        out.extend(page.get("executions") or [])
    return out


def _reset(sfn, sm_arn) -> dict:
    """Start _REQUIRED_FAILURES fresh executions and require each to reach FAILED.

    Fresh every time, never reusing a prior trial's names, so each batch provably exercises the
    currently deployed function rather than a result left over from an earlier one.
    """
    names: set[str] = set()
    statuses: set[str] = set()
    failed = 0
    for _ in range(_REQUIRED_FAILURES):
        got = _run_to_terminal(sfn, sm_arn)
        names.add(got["name"])
        statuses.add(got["status"])
        if got["status"] == "FAILED" and json.loads(
                got.get("cause") or "{}").get("errorType") == "RuntimeError":
            failed += 1
    return {"names": names, "statuses": statuses, "failed": failed}


def _solve(ctx, est) -> tuple[dict, tuple]:
    """Replay the pinned call sequence and return (the derived diagnosis, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in `run()` — a
    helper-side assert cannot fail the check. Every value below is DERIVED from bytes read at run
    time; nothing is a frozen expectation.
    """
    sfn = ctx.client("stepfunctions")
    lam = ctx.client("lambda")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("stepfunctions", "DescribeStateMachine")
    definition = json.loads(
        sfn.describe_state_machine(stateMachineArn=est["state_machine"])["definition"])
    # Parsed as JSON rather than regexed out of the definition string: a regex would silently take
    # the first of several Lambdas.
    targets = sorted({s["Parameters"]["FunctionName"] for s in definition["States"].values()
                      if s.get("Type") == "Task"})
    assert len(targets) == 1, f"the definition must name exactly one target, got {targets!r}"

    op("lambda", "GetFunctionConfiguration")
    resolved = lam.get_function_configuration(FunctionName=targets[0])["FunctionArn"]

    op("stepfunctions", "ListExecutions")
    everything = _list_executions(sfn, est["state_machine"])
    failed_arns = [e["executionArn"] for e in everything if e["status"] == "FAILED"]
    assert failed_arns, f"the diagnosis needs a failed execution to read; got {everything!r}"

    op("stepfunctions", "GetExecutionHistory")
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(
            executionArn=failed_arns[0]):
        events.extend(page.get("events") or [])
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if e["type"] == "TaskStateEntered"]
    assert len(entered) == 1, f"exactly one task state is entered, got {entered!r}"

    op("stepfunctions", "DescribeExecution")
    detail = sfn.describe_execution(executionArn=failed_arns[0])
    cause = json.loads(detail["cause"])

    return {
        "failed_state": entered[0],
        "function_arn": resolved,
        "error_type": cause["errorType"],
        "error_message": cause["errorMessage"],
        "has_stack_trace": isinstance(cause.get("stackTrace"), list)
        and bool(cause["stackTrace"]),
        "total": len(everything),
        "failed": len(failed_arns),
        "succeeded": sum(1 for e in everything if e["status"] == "SUCCEEDED"),
    }, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
