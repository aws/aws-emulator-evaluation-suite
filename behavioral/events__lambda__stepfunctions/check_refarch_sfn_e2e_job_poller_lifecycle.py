"""refarch-sfn-e2e-job-poller-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "refarch-sfn-e2e-job-poller-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from an ordinary CRUD round
#: trip; the leading `deploy` token is what makes the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation and logs are exercised hard but as INFRASTRUCTURE of
#: the replay -- the deploy/destroy front-end and the teardown observable -- not as what is under test.
SERVICES = ["stepfunctions", "lambda", "events"]

#: Four phases, as a literal a gate can `ast.literal_eval`, each entered through a `with`
#: block. FOUR is the honest count for this task and the three omissions are recorded in the report's
#: `lifecycle.phases_omitted`: the estate has no BucketDeployment or seeding construct, so nothing
#: this task consumes is seeded; and there is no `pre_invoke` or `post_invoke`, because the task is
#: read-only introspection with no mutation to restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

#: A declared poll deadline above 300s, which is what lifts this suite's re-validation ceiling from
#: 300s to 1800s via behavioral_validate._check_timeout_for. It is needed: none of stepfunctions,
#: lambda or events is in _HEAVY_PROVISION_SERVICES, and the CFN apply plus the 30s Wait plus the
#: delete measure well past 300s together.
_LIFECYCLE_DEADLINE_S = 600

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "stepfunctions_job_poller" / "template.json"


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deploys a CloudFormation-wired Step Functions job poller, replays a fixed operation sequence
    that derives its answer from the deployed definition and a real execution history, reaps the log
    groups the delete leaves behind, and destroys it -- each phase depends on the one before.
    """
    # The fixed trajectory lives below as `_Trajectory`, so the check stays one self-contained file
    # whose digest covers the sequence it is graded against.
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["state_machine_arn"], f"the stack produced no StateMachineArn output: {est!r}"
        assert est["rule_name"], f"the stack produced no RuleName output: {est!r}"
        # The stack's own view and the services' views must agree: a stack that reports
        # CREATE_COMPLETE while the state machine is not ACTIVE has not finished provisioning.
        desc = ctx.client("stepfunctions").describe_state_machine(
            stateMachineArn=est["state_machine_arn"])
        assert desc["status"] == "ACTIVE", (
            f"the deployed state machine is {desc['status']!r}, not ACTIVE"
        )
        assert desc["name"] == est["state_machine_name"], (
            f"the machine's name {desc['name']!r} disagrees with the stack output "
            f"{est['state_machine_name']!r}"
        )
        for fn_name in (est["submit_function"], est["check_function"]):
            state = ctx.client("lambda").get_function_configuration(
                FunctionName=fn_name)["State"]
            assert state == "Active", f"function {fn_name!r} is {state!r}, not Active"

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        # The frozen sequence is GRADED, not decoration: this is the claim that these ops
        # sufficed and nothing outside them was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # Every value below is DERIVED at run time from the deployed definition and the execution
        # history. Freezing any of them would turn the derivation into a constant, and the check would
        # then pass against an emulator that returned the wrong definition.
        assert sorted(answer) == sorted(trajectory.DERIVED_KEYS), (
            f"the trajectory derived {sorted(answer)!r}, the frozen key set is "
            f"{sorted(trajectory.DERIVED_KEYS)!r}"
        )
        assert answer["checkstatus_task_states"] == 2, (
            f"two Task states in the deployed definition should invoke the CheckStatus function; the "
            f"definition has {answer['checkstatus_task_states']}"
        )
        assert answer["checkstatus_invocations"] == 2, (
            f"a production-shaped execution should invoke CheckStatus exactly twice; the history "
            f"implies {answer['checkstatus_invocations']}"
        )
        assert answer["wait_state_entries"] == 1, (
            f"the Wait->CheckStatus loop must not iterate, because SubmitJob hard-codes SUCCEEDED; "
            f"the history entered the Wait state {answer['wait_state_entries']} times"
        )
        assert answer["choice_default_target"] == "Wait30Seconds", (
            f"the Choice's Default branch is the loop's back edge and must re-enter the Wait state; "
            f"it points at {answer['choice_default_target']!r}"
        )
        assert answer["target_input_present"] is False, (
            "the cron rule's target must declare NO Input, so the poller receives EventBridge's own "
            "envelope and SubmitJob's event['id'] is the EventBridge event id; the deployed target "
            "carries an Input"
        )
        assert answer["state_machine_timeout_seconds"] == 300, (
            f"the machine-level TimeoutSeconds should be 300; the deployed definition "
            f"declares {answer['state_machine_timeout_seconds']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING for tidiness, cosmetic for destroy: `delete_function` -- and therefore the stack
        # delete in phase 4 -- does NOT remove /aws/lambda/<fn>, so both log groups outlive the stack
        # and must be cleaned up here directly, by name, rather than left for anything that walks the
        # two services afterward. And one delete is one ROUND, not a teardown: a log stream buffered by
        # an invocation that already returned can flush after the delete and recreate the group.
        reaped = _reap_log_groups(ctx, [est["submit_function"], est["check_function"]])
        assert reaped == {est["submit_function"]: True, est["check_function"]: True}, (
            f"both Lambda log groups must be reaped to convergence before destroy; got {reaped!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, using the stack NAME. Measured
        # elsewhere: with the StackId ARN this call SUCCEEDS after DELETE_COMPLETE and returns every
        # resource as DELETE_COMPLETE, so an author who keeps the id writes an assertion that fails
        # against correct AWS.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}) -- the delete did not release them"
        )
        # The state machine is the one resource whose absence IS promptly assertable, and it is what
        # the stack existed for.
        sm_got = _absent_error(
            lambda: ctx.client("stepfunctions").describe_state_machine(
                stateMachineArn=est["state_machine_arn"])
        )
        assert sm_got == (
            "StateMachineDoesNotExist", f"State Machine Does Not Exist: '{est['state_machine_arn']}'"
        ), f"the state machine must be gone after destroy; DescribeStateMachine returned {sm_got!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the fixed trajectory =====
class _Trajectory:
    """The fixed SDK-operation sequence that answers the job-poller lifecycle question.

    Synthesised once, verified against real AWS, then fixed: a live model synthesising calls at run
    time cannot be an oracle -- it is non-deterministic, so nothing can be graded against it.
    """

    #: In first-issue order. The lifecycle check records each op as it fires and asserts equality, so
    #: this sequence is a graded claim: it was sufficient to answer the task, and nothing outside it
    #: was needed.
    OPS = (
        ("stepfunctions", "ListStateMachines"),
        ("stepfunctions", "DescribeStateMachine"),
        ("lambda", "GetFunction"),
        ("events", "DescribeRule"),
        ("events", "ListTargetsByRule"),
        ("stepfunctions", "StartExecution"),
        ("stepfunctions", "DescribeExecution"),
        ("stepfunctions", "GetExecutionHistory"),
    )

    #: The shape of what the check derives, kept separate from the value it asserts. The check
    #: computes each of these from the definition and the execution history at run time: freezing the
    #: derived numbers would turn a derivation test into a constant, and the check would then pass
    #: against a target that returned the wrong definition.
    DERIVED_KEYS = ("checkstatus_task_states", "checkstatus_invocations", "wait_state_entries",
                    "choice_default_target", "target_input_present", "state_machine_timeout_seconds")


# ===== self-contained helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, never a wrapper frame: the runner keeps only the last few
    formatted traceback entries. An AssertionError stays an AssertionError -- the runner grades those
    MISMATCH and everything else ERROR -- and a non-assertion's original text is interpolated, because
    the "emulator never came up" signal is derived from the detail string.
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
        """Printed from on_cleanup, so it survives a timeout -- the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-poller-e2e-")
    names = {
        "StateMachineName": ctx.unique_name("sim2real-poller-sm-"),
        "SubmitFunctionName": ctx.unique_name("sim2real-poller-submit-"),
        "CheckStatusFunctionName": ctx.unique_name("sim2real-poller-check-"),
        "RuleName": ctx.unique_name("sim2real-poller-rule-"),
        "LambdaRoleName": ctx.unique_name("sim2real-poller-lambdarole-"),
        "StateMachineRoleName": ctx.unique_name("sim2real-poller-smrole-"),
        "RuleRoleName": ctx.unique_name("sim2real-poller-rulerole-"),
    }
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=420.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body as phase 4, so a check that dies before destroy still
        tears down; a failed delete raises so the runner records it in cleanup_detail."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    def _log_group_net() -> None:
        """The log groups outlive the stack, so the net covers phase 3 failing or never running."""
        left = _reap_log_groups(ctx, [names["SubmitFunctionName"], names["CheckStatusFunctionName"]])
        assert all(left.values()), f"log group(s) did not converge to absent: {left!r}"

    # Registered BEFORE the create: a check killed mid-apply otherwise strands the stack. LIFO then
    # replays the nets in phase order -- log groups (phase 3) before the stack (phase 4).
    ctx.on_cleanup(_delete_net)
    ctx.on_cleanup(_log_group_net)
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in names.items()],
    )
    # Poll for ANY terminal state, then assert on success. Waiting only for CREATE_COMPLETE means a
    # ROLLBACK_COMPLETE stack spins for the whole window and reports a timeout instead of the status
    # that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "ROLLBACK_IN_PROGRESS", "GONE"),
        timeout_s=420.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {
        "stack": stack,
        "state_machine_arn": outs.get("StateMachineArn", ""),
        "state_machine_name": outs.get("StateMachineName", ""),
        "submit_function": outs.get("SubmitJobFunctionName", ""),
        "check_function": outs.get("CheckStatusFunctionName", ""),
        "rule_name": outs.get("RuleName", ""),
        "destroy": _delete,
    }


def _reap_log_groups(ctx, function_names) -> dict:
    """Delete each /aws/lambda/<fn> group and poll for REAPPEARANCE over a bounded window.

    One delete_log_group is one ROUND, not a teardown: a stream buffered by an invocation that already
    returned can flush after the delete and recreate the group. Returns {function: converged}, so a
    non-convergence is a leak the caller reports rather than a hang.
    """
    from botocore.exceptions import ClientError

    logs = ctx.client("logs")
    out = {}
    for fn_name in function_names:
        group = f"/aws/lambda/{fn_name}"
        converged = False
        for _ in range(6):
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            time.sleep(5)
            if not _log_group_exists(ctx, group):
                converged = True
                break
        out[fn_name] = converged
    return out


def _log_group_exists(ctx, group: str) -> bool:
    """Paginated and matched EXACTLY: describe_log_groups' prefix filter narrows the page without
    bounding it, and a prefix match would also see an unrelated longer group name."""
    logs = ctx.client("logs")
    assert logs.can_paginate("describe_log_groups"), "describe_log_groups has no paginator"
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=group):
        for found in page.get("logGroups") or []:
            if found["logGroupName"] == group:
                return True
    return False


def _solve(ctx, est) -> tuple[dict, tuple]:
    """Replay the fixed operation sequence against the deployed stack; return (derived answer, ops fired).

    Returned rather than asserted here so the comparisons are graded assertions in run(): a
    helper-side assert cannot fail the check.

    Every value is DERIVED from bytes read at run time -- the definition the deployed machine reports
    and the history a real execution produced -- never from a frozen constant.
    """
    sfn = ctx.client("stepfunctions")
    events = ctx.client("events")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    # 1. Find the machine by NAME over the paginated list, the way a human operator would, rather
    #    than by using the ARN the stack handed back.
    op("stepfunctions", "ListStateMachines")
    assert sfn.can_paginate("list_state_machines"), "list_state_machines has no paginator"
    found = [m for page in sfn.get_paginator("list_state_machines").paginate()
             for m in page["stateMachines"] if m["name"] == est["state_machine_name"]]
    assert len(found) == 1, (
        f"exactly one state machine should be named {est['state_machine_name']!r}; ListStateMachines "
        f"returned {len(found)}"
    )
    sm_arn = found[0]["stateMachineArn"]

    # 2. Read the deployed definition and derive the graph facts from it.
    op("stepfunctions", "DescribeStateMachine")
    definition = json.loads(sfn.describe_state_machine(stateMachineArn=sm_arn)["definition"])
    states = definition["States"]

    # 3. The CheckStatus function's ARN, so the fan-in count is by IDENTITY and not by state name.
    op("lambda", "GetFunction")
    check_arn = ctx.client("lambda").get_function(
        FunctionName=est["check_function"])["Configuration"]["FunctionArn"]
    check_tasks = [name for name, st in states.items()
                   if st.get("Type") == "Task"
                   and st.get("Parameters", {}).get("FunctionName") == check_arn]

    choice = [name for name, st in states.items() if st.get("Type") == "Choice"]
    assert len(choice) == 1, f"expected exactly one Choice state; the definition has {choice!r}"

    # 4. The trigger, and whether it supplies a custom input.
    op("events", "DescribeRule")
    rule = events.describe_rule(Name=est["rule_name"])
    assert rule["ScheduleExpression"] == "cron(0 18 ? * MON-FRI *)", (
        f"the deployed rule should carry the weekday cron; got "
        f"{rule.get('ScheduleExpression')!r}"
    )
    op("events", "ListTargetsByRule")
    targets = events.list_targets_by_rule(Rule=est["rule_name"], Limit=100)["Targets"]
    assert len(targets) == 1, (
        f"the rule should carry exactly one target; got {[t.get('Id') for t in targets]!r}"
    )

    # 5-7. Then RUN it, which is where the answer stops being an inference. The barrier
    #      matters even here: CreateStateMachine returns before states.amazonaws.com can assume the
    #      role, and a poller with a broken Choice also terminates non-SUCCEEDED.
    op("stepfunctions", "StartExecution")
    op("stepfunctions", "DescribeExecution")
    exec_arn, desc = None, None
    for _ in range(8):
        exec_arn = sfn.start_execution(
            stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-poller-exec-"),
            input=json.dumps({"id": "sim2real-lifecycle-job"}),
        )["executionArn"]
        desc = _poll(lambda a=exec_arn: sfn.describe_execution(executionArn=a),
                     lambda d: d["status"] != "RUNNING",
                     timeout_s=180.0, interval_s=3.0,
                     description=f"execution {exec_arn} terminal")
        if not (desc["status"] == "FAILED"
                and "not authorized to assume the provided role" in (desc.get("cause") or "")):
            break
        time.sleep(3)
    assert desc["status"] == "SUCCEEDED", (
        f"the deployed poller should run to SUCCEEDED; got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={(desc.get('cause') or '')[:200]!r}"
    )

    op("stepfunctions", "GetExecutionHistory")
    assert sfn.can_paginate("get_execution_history"), "get_execution_history has no paginator"
    entries: dict[str, int] = {}
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        for event in page["events"]:
            details = event.get("stateEnteredEventDetails")
            if details:
                entries[details["name"]] = entries.get(details["name"], 0) + 1
    assert entries, "the execution history reports no state entries at all"

    answer = {
        "checkstatus_task_states": len(check_tasks),
        "checkstatus_invocations": sum(entries.get(name, 0) for name in check_tasks),
        "wait_state_entries": sum(
            n for name, n in entries.items() if states.get(name, {}).get("Type") == "Wait"),
        "choice_default_target": states[choice[0]].get("Default"),
        "target_input_present": "Input" in targets[0],
        "state_machine_timeout_seconds": definition.get("TimeoutSeconds"),
    }
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
