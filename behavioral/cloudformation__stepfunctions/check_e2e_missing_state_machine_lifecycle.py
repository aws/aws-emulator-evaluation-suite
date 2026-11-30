"""e2e-missing-state-machine-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "e2e-missing-state-machine-lifecycle"

#: Both `e2e` and `lifecycle`: that pair is how the gate tells this whole-task replay from the many
#: shipped checks whose GROUP is plain `lifecycle` and which are ordinary CRUD round trips. The leading
#: `deploy` token is what makes the deployments/ sibling a requirement.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. `logs` and `iam` are exercised, but as infrastructure OF the replay —
#: the vended log destination and the execution role — not as what is under test.
SERVICES = ["cloudformation", "stepfunctions"]

#: All seven: this replay carries both a pre_invoke and a post_invoke hook around the solve, so an
#: honest replay of it has seven phases rather than five or six.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-state-machine-drift" / "template.json"

#: The longest single wait in the replay: a stack transition, and the drift detection inside solve.
#: Declared here because it is the number that decides how long the check waits, which is the only
#: lever there is — an env-var slow-check flag would ship {"skipped": true, "passed": true} and turn
#: a check that never ran into a reported pass.
_STACK_DEADLINE_S = 600.0


# A FIXED sequence of SDK calls a correct diagnosis issues against this scenario, synthesised once and
# verified against real AWS. A diagnosis synthesising calls at run time cannot be an oracle — it is
# non-deterministic, so nothing can be graded against it — so the sequence lives here as SDK operations
# and the check compares what it fired against `_TRAJECTORY_OPS`.
#
# The DERIVATION is not fixed. Which resource drifted, what status CloudFormation reports and which
# error Step Functions raises are all computed from the bytes read at run time; a fixed answer would
# turn the diagnosis into a constant and let the check pass against a target whose describes returned
# something else entirely.
#
# One deliberate substitution from a CloudTrail-based diagnosis: CloudTrail's management-event delivery
# AWS documents at up to 15 minutes and bounds nowhere, so any assertion over it is a wall-clock
# assertion a faithful emulator would fail. Drift detection answers the same question out of
# CloudFormation's own record and completed in about 5 s when measured.

#: The operations the solve phase issues, in the order it first issues each. Recorded as they fire and
#: compared with `assert fired == _TRAJECTORY_OPS`, which is what makes "this sequence was sufficient
#: and nothing outside it was needed" a falsifiable claim rather than a decoration.
_TRAJECTORY_OPS = (
    ("cloudformation", "DescribeStacks"),
    ("cloudformation", "ListStackResources"),
    ("stepfunctions", "DescribeStateMachine"),
    ("cloudformation", "DetectStackDrift"),
    ("cloudformation", "DescribeStackDriftDetectionStatus"),
    ("cloudformation", "DescribeStackResourceDrifts"),
)

#: The three facts a correct diagnosis of this scenario must contain, as the KEYS the check derives at
#: run time. Named here so the check's assertion reads as "the diagnosis contains these three findings"
#: rather than as three unrelated asserts.
_TRAJECTORY_REQUIRED_FINDINGS = ("stack_status", "resource_status", "state_machine_error")


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a stack, drive it into the same missing-state-machine state twice, diagnose it with a
    fixed sequence of calls, restore and prove the restore works by executing it, then clean up and
    destroy — each phase depends on the one before, so a target that gets six of seven right still fails."""
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["outputs"]["StateMachineArn"].endswith(
            ":stateMachine:" + est["outputs"]["StateMachineName"]
        ), (
            f"the stack's StateMachineArn output {est['outputs']['StateMachineArn']!r} does not end in "
            f"the name it also exports, {est['outputs']['StateMachineName']!r}"
        )
        resources = _resources(ctx, est["stack"])
        assert resources["TaskOrchestrator"] == (
            "AWS::StepFunctions::StateMachine",
            "CREATE_COMPLETE",
            est["outputs"]["StateMachineArn"],
        ), (
            f"the stack's state machine resource is {resources['TaskOrchestrator']!r}; its physical id "
            f"must be the ARN the outputs name"
        )

    with j.phase("setup"):
        # The setup state: a machine in its single terminal state,
        # logging where the template said, with one execution's history already delivered. Reproduced
        # as STATE, never by running a script.
        arn = est["outputs"]["StateMachineArn"]
        live = _poll(
            lambda: _describe(ctx, arn),
            lambda d: d is not None and d["status"] == "ACTIVE",
            timeout_s=180.0, description="the deployed state machine reached ACTIVE",
        )
        assert live["status"] == "ACTIVE", f"the deployed machine reports {live['status']!r}"
        declared = json.loads(TEMPLATE.read_text())["Resources"]["TaskOrchestrator"]["Properties"]
        assert live["definition"] == declared["DefinitionString"], (
            f"the deployed definition is not the template's DefinitionString: {live['definition']!r}"
        )
        logging_cfg = live["loggingConfiguration"]
        assert logging_cfg["level"] == "ALL", (
            f"the deployed loggingConfiguration is {logging_cfg!r}, but the template declared level ALL"
        )
        assert logging_cfg["includeExecutionData"] is True, (
            f"the deployed loggingConfiguration is {logging_cfg!r}, but the template declared "
            f"IncludeExecutionData true"
        )
        destination = logging_cfg["destinations"][0]["cloudWatchLogsLogGroup"]["logGroupArn"]
        assert est["log_group"] in destination, (
            f"the log destination is {destination!r}, which does not name the stack's log group "
            f"{est['log_group']!r} — the routing was declared and must be honoured"
        )
        seeded = _execute(ctx, arn, ctx.unique_name("seed-"), {"taskId": "ok"})
        assert seeded["status"] == "SUCCEEDED", (
            f"the seeding execution reached {seeded['status']!r} (error={seeded.get('error')!r}); the "
            f"log-routing assertion below would otherwise be about work that never happened"
        )
        streams = _poll(
            lambda: _log_streams(ctx, est["log_group"]),
            lambda s: len(s) > 0,
            timeout_s=300.0, description=f"{est['log_group']} received the execution's history",
        )
        assert len(streams) >= 1, (
            f"the declared vended log group holds {len(streams)} streams after a successful execution"
        )
        assert any(est["outputs"]["StateMachineName"] in s for s in streams), (
            f"the vended streams are {streams!r}; none is named after the state machine "
            f"{est['outputs']['StateMachineName']!r}, so the routing cannot be attributed"
        )

    with j.phase("pre_invoke"):
        # pre_invoke ensures the machine exists, captures its live config, then deletes it
        # and waits until describe reports it gone. Run it TWICE and require the two to agree: the
        # hook reruns after a partial failure, and the reset relies on exactly that
        # self-healing ("a prior trial's post_invoke never ran").
        first = _reset(ctx, est)
        second = _reset(ctx, est)
        assert second["absent_code"] == first["absent_code"] == "StateMachineDoesNotExist", (
            f"the two reset cycles converged to {first['absent_code']!r} and "
            f"{second['absent_code']!r}; both must leave the ARN reporting StateMachineDoesNotExist"
        )
        assert second["baseline"] == first["baseline"], (
            f"the reset is not idempotent: it captured {first['baseline']!r} then "
            f"{second['baseline']!r}, so each trial would restore a different resource"
        )
        assert second["arn"] == first["arn"] == est["outputs"]["StateMachineArn"], (
            f"the reset cycles saw ARNs {first['arn']!r} and {second['arn']!r}; recreating under the "
            f"same name must reuse the ARN the stack recorded"
        )
        baseline = second["baseline"]

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        # The fixed sequence is GRADED, not decorative: recording the ops as they fire is what makes
        # "this sequence was sufficient and nothing outside it was needed" falsifiable.
        assert fired == _TRAJECTORY_OPS, (
            f"the trajectory fired {fired!r}, the fixed sequence is {_TRAJECTORY_OPS!r}"
        )
        missing = [k for k in _TRAJECTORY_REQUIRED_FINDINGS if k not in answer]
        assert missing == [], (
            f"the trajectory derived {sorted(answer)!r} and so is missing {missing!r}; the "
            f"ground truth names all of {list(_TRAJECTORY_REQUIRED_FINDINGS)!r}"
        )
        # Every finding is DERIVED from bytes read in this phase, never frozen.
        assert answer["stack_status"] == "CREATE_COMPLETE", (
            f"CloudFormation reports the stack as {answer['stack_status']!r}; the whole question is "
            f"why a successful deployment has no resource"
        )
        assert answer["resource_status"] == "CREATE_COMPLETE", (
            f"CloudFormation reports the state machine resource as {answer['resource_status']!r}; it "
            f"records the deployment, not the resource's existence"
        )
        assert answer["state_machine_error"] == "StateMachineDoesNotExist", (
            f"Step Functions answered {answer['state_machine_error']!r} for the ARN CloudFormation "
            f"still claims to manage"
        )
        assert answer["drift"] == "DELETED", (
            f"drift detection resolved the resource to {answer['drift']!r}, expected DELETED — that is "
            f"what turns the stale stack view into an actionable answer"
        )
        assert answer["stack_drift"] == "DRIFTED", (
            f"the stack's drift status is {answer['stack_drift']!r} while one resource is DELETED"
        )
        assert answer["in_sync_siblings"] == ["StateMachineLogGroup", "StateMachineRole"], (
            f"the resources detected IN_SYNC are {answer['in_sync_siblings']!r}; without untouched "
            f"siblings 'DRIFTED' says nothing about which resource is missing"
        )

    with j.phase("post_invoke"):
        # post_invoke recreates the machine from the baseline pre_invoke captured. The
        # GRADED calls are here on the happy path: a defect found only by an on_cleanup net can never
        # fail the check, because run_cleanups discards the exception.
        restored = _restore(ctx, est, baseline)
        assert restored["stateMachineArn"] == est["outputs"]["StateMachineArn"], (
            f"the restore produced {restored['stateMachineArn']!r}, not the ARN the stack recorded "
            f"({est['outputs']['StateMachineArn']!r}) — the whole per-trial arrangement depends on the "
            f"ARN being derived from the name"
        )
        back = _poll(
            lambda: _describe(ctx, est["outputs"]["StateMachineArn"]),
            lambda d: d is not None and d["status"] == "ACTIVE",
            timeout_s=180.0, description="the restored state machine reached ACTIVE",
        )
        assert _baseline_of(back) == baseline, (
            f"the restored machine reads {_baseline_of(back)!r}, the captured baseline was {baseline!r} "
            f"— a restore that changes the definition, the role or the log routing is not a restore"
        )
        # ...and it is observable by BEHAVIOUR, not only by describe.
        proof = _execute(ctx, est["outputs"]["StateMachineArn"], ctx.unique_name("restored-"),
                         {"taskId": "ok"})
        assert proof["status"] == "SUCCEEDED", (
            f"the restored machine's execution reached {proof['status']!r} "
            f"(error={proof.get('error')!r}); a describable-but-unrunnable restore is not one"
        )
        assert json.loads(proof["output"])["detail"]["status"] == "NORMALIZED", (
            f"the restored machine produced output {proof['output']!r}; it is describable but it is "
            f"not running the definition that was restored"
        )
        after = _solve(ctx, est)[0]
        assert after["state_machine_error"] == _SUCCEEDED, (
            f"the ARN still answers {after['state_machine_error']!r} after the restore, and drift "
            f"still reads {after['drift']!r} — post_invoke has to leave the next trial something to "
            f"delete"
        )

    with j.phase("cleanup"):
        # COSMETIC: destroy would remove this log group anyway. It is graded as a LOOP because one
        # delete is one round — a stream buffered by an execution that already returned can flush after
        # the delete and recreate the group.
        rounds = _reap_log_group(ctx, est["log_group"])
        assert rounds is not None, (
            f"{est['log_group']} kept reappearing after every delete; the reap never converged and the "
            f"account is released dirty"
        )
        assert _log_group_present(ctx, est["log_group"]) is False, (
            f"{est['log_group']} is still present after the reap converged on round {rounds}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, not the data service's: a deleted stack no
        # longer describes its resources, and that IS what "the stack was destroyed" means. Absence
        # through Step Functions would be a race, since the ARN answers for a while after the delete.
        code = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{code!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries. An AssertionError stays an AssertionError (the runner grades those
    MISMATCH and everything else ERROR) and a non-assertion's original text is interpolated, because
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
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _tolerate(fn, *not_found: str) -> None:
    """Run fn(); only the listed not-found codes mean the target state is already reached — any
    other failure raises, so a genuinely failed call is never mistaken for a clean no-op."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in not_found:
            return
        raise


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_SUCCEEDED = "<succeeded>"


def _absent_code(fn) -> str:
    """The error code fn() raises, or _SUCCEEDED when it SUCCEEDS — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0][
            "StackStatus"
        ]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs.

    Every physical name is tokenised: a fixed name collides with a
    concurrent run in the same account and makes the replay non-idempotent.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2e-")
    sm_name = ctx.unique_name("sim2real-scn-e2esm-")
    role_name = ctx.unique_name("sim2real-scn-e2erole-")
    log_group = "/aws/vendedlogs/states/" + ctx.unique_name("sim2real-scn-e2esm-")
    state = {"deleted": None}

    def _destroy() -> int:
        """Idempotent-once by STATE, not structure, so the net below is still a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _destroy_net() -> None:
        """The on_cleanup slot: same body, and a failed delete raises so the runner records it in
        cleanup_detail instead of leaving the leak invisible."""
        rc = _destroy()
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_destroy_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    # The log group is recreated out of band by phase 3's restore, so it can outlive the stack that
    # declared it; its own net is registered here, before anything can create it.
    ctx.on_cleanup(
        lambda: _tolerate(lambda: ctx.client("logs").delete_log_group(logGroupName=log_group),
                          "ResourceNotFoundException")
    )
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
        Parameters=[
            {"ParameterKey": "StateMachineName", "ParameterValue": sm_name},
            {"ParameterKey": "RoleName", "ParameterValue": role_name},
            {"ParameterKey": "LogGroupName", "ParameterValue": log_group},
        ],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state",
    )
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "log_group": log_group, "destroy": _destroy}


def _resources(ctx, stack: str) -> dict:
    """Logical id -> (type, status, physical id). PAGINATED: DescribeStackResources caps at 100."""
    out: dict[str, tuple[str, str, str]] = {}
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
        StackName=stack
    ):
        for r in page["StackResourceSummaries"]:
            out[r["LogicalResourceId"]] = (
                r["ResourceType"], r["ResourceStatus"], r.get("PhysicalResourceId", ""),
            )
    return out


def _describe(ctx, arn: str):
    """The state machine's description, or None when it does not exist."""
    from botocore.exceptions import ClientError

    try:
        return ctx.client("stepfunctions").describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return None
        raise


def _baseline_of(desc: dict) -> dict:
    """The four fields a restore must reproduce, in a form two describes can be compared on."""
    return {
        "definition": desc["definition"],
        "roleArn": desc["roleArn"],
        "type": desc.get("type", "STANDARD"),
        "loggingConfiguration": json.dumps(desc["loggingConfiguration"], sort_keys=True),
    }


def _execute(ctx, arn: str, name: str, payload: dict) -> dict:
    """Start one execution and poll to any terminal status. Never asserts how long it took."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=arn, name=name, input=json.dumps(payload)
    )["executionArn"]
    return _poll(
        lambda: sfn.describe_execution(executionArn=exec_arn),
        lambda d: d["status"] != "RUNNING",
        timeout_s=180.0, interval_s=2.0, description=f"{exec_arn} reached a terminal status",
    )


def _log_streams(ctx, log_group: str) -> list[str]:
    """PAGINATED stream names, or [] while the group does not exist yet."""
    from botocore.exceptions import ClientError

    names: list[str] = []
    try:
        for page in ctx.client("logs").get_paginator("describe_log_streams").paginate(
            logGroupName=log_group
        ):
            names.extend(s["logStreamName"] for s in page["logStreams"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return names


def _log_group_present(ctx, log_group: str) -> bool:
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=log_group
    ):
        if any(g["logGroupName"] == log_group for g in page["logGroups"]):
            return True
    return False


def _reap_log_group(ctx, log_group: str, *, rounds: int = 6, interval_s: float = 5.0):
    """Delete, then poll for REAPPEARANCE over a bounded window. Returns the round it converged on, or
    None when it never did. `delete_log_group` is one round, not a teardown."""
    logs = ctx.client("logs")
    for attempt in range(1, rounds + 1):
        _tolerate(lambda: logs.delete_log_group(logGroupName=log_group), "ResourceNotFoundException")
        reappeared = False
        for _ in range(4):
            time.sleep(interval_s)
            if _log_group_present(ctx, log_group):
                reappeared = True
                break
        if not reappeared:
            return attempt
    return None


def _restore(ctx, est: dict, baseline: dict) -> dict:
    """Recreate under the SAME name from the captured baseline, tolerating an in-flight delete.

    StateMachineDeleting is the documented answer while the previous incarnation drains, so the retry
    is bounded rather than a bare sleep. The log group is recreated first: the restored machine
    declares it as its log destination and the destination has to exist.
    """
    from botocore.exceptions import ClientError

    logs, sfn = ctx.client("logs"), ctx.client("stepfunctions")
    if not _log_group_present(ctx, est["log_group"]):
        _tolerate(lambda: logs.create_log_group(logGroupName=est["log_group"]),
                  "ResourceAlreadyExistsException")
    deadline = time.monotonic() + 300.0
    last = None
    while True:
        try:
            return sfn.create_state_machine(
                name=est["outputs"]["StateMachineName"],
                definition=baseline["definition"],
                roleArn=baseline["roleArn"],
                type=baseline["type"],
                loggingConfiguration=json.loads(baseline["loggingConfiguration"]),
            )
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "StateMachineDeleting":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"the restore was still refused as StateMachineDeleting after 300s: {last}"
                ) from exc
            time.sleep(3)


def _reset(ctx, est: dict) -> dict:
    """The pre_invoke reset: ensure the machine exists, capture its live config, then
    delete it and wait until describe reports it gone.

    It recreates from the
    CloudFormation stack when a prior trial left the machine missing, and only then deletes — which is
    why calling this twice is a real convergence test rather than a no-op the second time.
    """
    arn = est["outputs"]["StateMachineArn"]
    desc = _describe(ctx, arn)
    if desc is None:
        declared = json.loads(TEMPLATE.read_text())["Resources"]["TaskOrchestrator"]["Properties"]
        role_name = est["outputs"]["StateMachineRoleName"]
        role_arn = ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]
        _restore(ctx, est, {
            "definition": declared["DefinitionString"],
            "roleArn": role_arn,
            "type": declared["StateMachineType"],
            "loggingConfiguration": json.dumps({
                "level": declared["LoggingConfiguration"]["Level"],
                "includeExecutionData": declared["LoggingConfiguration"]["IncludeExecutionData"],
                "destinations": [{"cloudWatchLogsLogGroup": {
                    "logGroupArn": _log_group_arn(ctx, est["log_group"])}}],
            }),
        })
        desc = _poll(lambda: _describe(ctx, arn), lambda d: d is not None and d["status"] == "ACTIVE",
                     timeout_s=180.0, description="the re-ensured state machine reached ACTIVE")
    baseline = _baseline_of(desc)

    ctx.client("stepfunctions").delete_state_machine(stateMachineArn=arn)
    code = _poll(
        lambda: _absent_code(
            lambda: ctx.client("stepfunctions").describe_state_machine(stateMachineArn=arn)
        ),
        lambda c: c != _SUCCEEDED,
        timeout_s=300.0, interval_s=3.0,
        description=f"{arn} stops answering DescribeStateMachine",
    )
    return {"arn": arn, "baseline": baseline, "absent_code": code}


def _log_group_arn(ctx, log_group: str) -> str:
    """The log group's ARN with the ':*' suffix Step Functions' log destination uses."""
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=log_group
    ):
        for g in page["logGroups"]:
            if g["logGroupName"] == log_group:
                arn = g["arn"]
                return arn if arn.endswith(":*") else arn + ":*"
    raise AssertionError(f"log group {log_group!r} does not exist, so it cannot be a log destination")


def _solve(ctx, est: dict) -> tuple[dict, tuple]:
    """Fire the fixed sequence of calls and return (the derived diagnosis, the ops it fired).

    Returned rather than asserted here so the comparison against `_TRAJECTORY_OPS` is a graded assertion
    in `run()` — a helper-side assert cannot fail the check. The derivation stays live: every value is
    read out of the responses in this call.
    """
    cfn, sfn = ctx.client("cloudformation"), ctx.client("stepfunctions")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("cloudformation", "DescribeStacks")
    stack = cfn.describe_stacks(StackName=est["stack"])["Stacks"][0]

    op("cloudformation", "ListStackResources")
    resources = _resources(ctx, est["stack"])
    sfn_resources = [
        (logical, status) for logical, (rtype, status, _pid) in resources.items()
        if rtype == "AWS::StepFunctions::StateMachine"
    ]
    assert len(sfn_resources) == 1, (
        f"the stack holds {len(sfn_resources)} state machine resources: {sfn_resources!r}"
    )

    op("stepfunctions", "DescribeStateMachine")
    sm_error = _absent_code(
        lambda: sfn.describe_state_machine(stateMachineArn=est["outputs"]["StateMachineArn"])
    )

    op("cloudformation", "DetectStackDrift")
    detection_id = cfn.detect_stack_drift(StackName=est["stack"])["StackDriftDetectionId"]

    op("cloudformation", "DescribeStackDriftDetectionStatus")
    done = _poll(
        lambda: cfn.describe_stack_drift_detection_status(StackDriftDetectionId=detection_id),
        lambda d: d["DetectionStatus"] != "DETECTION_IN_PROGRESS",
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"drift detection {detection_id} finished",
    )
    assert done["DetectionStatus"] == "DETECTION_COMPLETE", (
        f"drift detection ended as {done['DetectionStatus']!r} "
        f"({done.get('DetectionStatusReason')!r}), so its verdict grades nothing"
    )

    op("cloudformation", "DescribeStackResourceDrifts")
    # DescribeStackResourceDrifts has NO botocore paginator (get_paginator raises
    # OperationNotPageableError), so the NextToken loop is hand-rolled: the account is shared and a stack
    # that grew past one page would otherwise report a subset as the whole truth.
    drifts: dict[str, str] = {}
    token = None
    while True:
        kwargs = {"StackName": est["stack"]}
        if token:
            kwargs["NextToken"] = token
        page = cfn.describe_stack_resource_drifts(**kwargs)
        for d in page["StackResourceDrifts"]:
            drifts[d["LogicalResourceId"]] = d["StackResourceDriftStatus"]
        token = page.get("NextToken")
        if not token:
            break

    answer = {
        "stack_status": stack["StackStatus"],
        "resource_status": sfn_resources[0][1],
        "state_machine_error": sm_error,
        "drift": drifts.get(sfn_resources[0][0]),
        "stack_drift": done.get("StackDriftStatus"),
        "in_sync_siblings": sorted(k for k, v in drifts.items() if v == "IN_SYNC"),
    }
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
