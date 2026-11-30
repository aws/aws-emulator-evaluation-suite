"""distributed-map-child-outcomes-stay-off-parent-execution-metrics."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-child-outcomes-stay-off-parent-execution-metrics"
GROUP = "metrics"
SERVICES = ['cloudwatch', 'stepfunctions']

_SFN_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, statements=None):
    """An execution role for this check's state machine, with an optional inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-sfn-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_SFN_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="task", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="task"), "NoSuchEntity"))
    return arn


def _create_with_role(ctx, sfn, definition, role_arn, *, sm_type="EXPRESS"):
    """Create a state machine with an already-created role; retried while CreateStateMachine
    itself still sees the fresh role as unusable."""
    deadline = time.monotonic() + 90.0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-behav-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, type=sm_type,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
            time.sleep(5)
    ctx.on_cleanup(lambda a=arn: _delete_state_machine(sfn, a))
    return arn


def _delete_state_machine(sfn, arn, timeout_s=300.0):
    """Delete the state machine and wait until DescribeStateMachine no longer finds it (it reads
    DELETING while executions drain); only not-found means gone, every other error raises."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except sfn.exceptions.StateMachineDoesNotExist:
        return
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except sfn.exceptions.StateMachineDoesNotExist:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"state machine {arn} still {status!r} {timeout_s}s after delete")
        time.sleep(3.0)


def _run_standard(ctx, sm_arn, payload=None, *, timeout_s=240.0):
    """Start a STANDARD execution and poll DescribeExecution until it is terminal."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload or {}))["executionArn"]
    deadline = time.monotonic() + timeout_s
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            sfn.stop_execution(executionArn=exec_arn)
            raise AssertionError(f"execution {exec_arn} still RUNNING after {timeout_s}s")
        time.sleep(2)


def _wait_role_assumable(ctx, sfn, role_arn, *, deadline_s=90.0):
    """Run a disposable Distributed Map state machine on *role_arn* until its ItemReader can
    assume it, so the state machine graded afterwards needs no retry of its own (which would
    otherwise add extra, counted executions to the very series under test). A plain Task's role
    assumption propagates on its own, separate schedule from a Distributed Map's ItemReader, so
    the warm-up must exercise the same Map/DISTRIBUTED path as the graded machine."""
    warmup_def = {"StartAt": "M", "States": {"M": {
        "Type": "Map", "ItemsPath": "$.items", "MaxConcurrency": 1,
        "ItemProcessor": {"ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                          "StartAt": "Ok", "States": {"Ok": {"Type": "Pass", "End": True}}},
        "End": True}}}
    warmup_arn = _create_with_role(ctx, sfn, warmup_def, role_arn, sm_type="STANDARD")
    deadline = time.monotonic() + deadline_s
    while True:
        desc = _run_standard(ctx, warmup_arn, {"items": [1]})
        transient = (
            desc["status"] == "FAILED"
            and "is not authorized to assume the provided role" in (desc.get("cause") or "")
        )
        if not transient:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"role {role_arn} still unassumable after {deadline_s}s: {desc!r}")
        time.sleep(4)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Distributed Map's child executions publish under the '<arn>/<label>' series, so the parent's
    own series counts only the parent executions, one per run, with no child outcome folded in.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    import datetime

    cw = ctx.client("cloudwatch")
    sfn = ctx.client("stepfunctions")
    definition = {"StartAt": "M", "States": {"M": {
        "Type": "Map", "Label": "Items", "ItemsPath": "$.items", "ToleratedFailureCount": 1,
        "ItemProcessor": {"ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                          "StartAt": "C", "States": {
                              "C": {"Type": "Choice", "Default": "Ok",
                                    "Choices": [{"Variable": "$", "NumericEquals": 2, "Next": "Bad"}]},
                              "Ok": {"Type": "Pass", "End": True},
                              "Bad": {"Type": "Fail", "Error": "ItemFailed"}}},
        "End": True}}}
    role_arn = _role(ctx, statements=[
        {"Effect": "Allow", "Action": ["states:StartExecution", "states:DescribeExecution",
                                        "states:StopExecution"], "Resource": "*"}])
    _wait_role_assumable(ctx, sfn, role_arn)
    sm_arn = _create_with_role(ctx, sfn, definition, role_arn, sm_type="STANDARD")

    def series(metric, arn):
        now = datetime.datetime.now(datetime.timezone.utc)
        resp = cw.get_metric_statistics(
            Namespace="AWS/States", MetricName=metric, Dimensions=[{"Name": "StateMachineArn", "Value": arn}],
            StartTime=now - datetime.timedelta(minutes=30), EndTime=now + datetime.timedelta(minutes=5),
            Period=3600, Statistics=["Sum"])
        return sum(p["Sum"] for p in resp["Datapoints"])

    def wait_parent_reaches(started, succeeded, *, timeout_s=420.0):
        """Poll the parent's own series until it reaches exactly the counts asserted next, then
        read ExecutionsFailed too; a later execution's own metric is the positive control that the
        pipeline is still live, not a quiet window."""
        deadline = time.monotonic() + timeout_s
        while True:
            seen_started = series("ExecutionsStarted", sm_arn)
            seen_succeeded = series("ExecutionsSucceeded", sm_arn)
            if seen_started >= started and seen_succeeded >= succeeded:
                return {"ExecutionsStarted": seen_started, "ExecutionsSucceeded": seen_succeeded,
                        "ExecutionsFailed": series("ExecutionsFailed", sm_arn)}
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"parent series only reached Started={seen_started} Succeeded={seen_succeeded}, "
                    f"expected Started>={started} Succeeded>={succeeded}"
                )
            time.sleep(2)

    desc = _run_standard(ctx, sm_arn, {"items": [1, 2, 3]})
    assert desc["status"] == "SUCCEEDED", (
        f"one tolerated item failure must leave the parent SUCCEEDED, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )

    # Positive control: a second, failure-free parent run is a later event that must still arrive
    # in the parent's own series, proving the metrics pipeline is still live for the read below.
    desc2 = _run_standard(ctx, sm_arn, {"items": [1, 1, 1]})
    assert desc2["status"] == "SUCCEEDED", (
        f"the control run must succeed, got {desc2['status']!r}"
    )

    parent = wait_parent_reaches(2, 2)
    assert parent == {"ExecutionsStarted": 2, "ExecutionsSucceeded": 2, "ExecutionsFailed": 0}, (
        f"the parent's own StateMachineArn series must count only the two parent runs, got {parent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
