"""cancel-jobs-blank-entry-refuses-whole-call-by-index."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-jobs-blank-entry-refuses-whole-call-by-index"
GROUP = "job-lifecycle"
SERVICES = ["batch"]

_LABEL = {"sim2real": "cancel-jobs-blank-entry"}
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SETTLE_S = 240
_TERMINAL = ("SUCCEEDED", "FAILED")

# What an UNMANAGED environment needs from its service role: its own ECS cluster and the reads
# and task calls Batch makes against it.
_ROLE_ACTIONS = [
    "ecs:CreateCluster",
    "ecs:DeleteCluster",
    "ecs:UpdateCluster",
    "ecs:DescribeClusters",
    "ecs:ListClusters",
    "ecs:ListContainerInstances",
    "ecs:DescribeContainerInstances",
    "ecs:DeregisterContainerInstance",
    "ecs:RegisterTaskDefinition",
    "ecs:DeregisterTaskDefinition",
    "ecs:DescribeTaskDefinition",
    "ecs:ListTaskDefinitions",
    "ecs:ListTaskDefinitionFamilies",
    "ecs:ListAccountSettings",
    "ecs:RunTask",
    "ecs:StartTask",
    "ecs:StopTask",
    "ecs:DescribeTasks",
    "ecs:ListTasks",
    "ecs:TagResource",
    "logs:CreateLogGroup",
    "logs:CreateLogStream",
    "logs:PutLogEvents",
    "logs:DescribeLogGroups",
    "iam:GetRole",
]


def _blank_message(index, request_id):
    return (f"Error executing request, Exception : Job at index {index} must be a non-blank "
            f"string., RequestId: {request_id}")


def _gone_on(undo, *missing):
    """Cleanup that runs undo() and treats only the listed not-found codes as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _poll(read, until, label):
    """Re-read every 2 s until until(value) holds, failing with the last value after _SETTLE_S."""
    stop = time.monotonic() + _SETTLE_S
    while True:
        seen = read()
        if until(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: condition not met in {_SETTLE_S}s, last saw {seen!r}")
        time.sleep(2)


def _refusal(call):
    """Return (code, message, request id) of the refusal; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _describe_env(bat, name):
    found = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _describe_queue(bat, name):
    found = bat.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _describe_job(bat, job_id):
    found = bat.describe_jobs(jobs=[job_id])["jobs"]
    return found[0] if found else None


def _service_role(ctx):
    """Create the role Batch assumes for the environment, with an inline policy."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-batchblank-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "batch.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_on(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ROLE_ACTIONS, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="environment", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone_on(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="environment"), "NoSuchEntity"))
    return arn


def _open_environment(bat, name, role_arn):
    """Create an UNMANAGED environment, retrying a bounded number of times while the new role
    cannot yet be assumed."""
    for attempt in range(1, 9):
        try:
            bat.create_compute_environment(
                computeEnvironmentName=name, type="UNMANAGED", state="ENABLED",
                serviceRole=role_arn, tags=dict(_LABEL),
            )
            return
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "").lower()
            if exc.response["Error"]["Code"] != "ClientException" or "role" not in text or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 20))


def _close_environment(bat, name):
    """Disable the environment, delete it once settled and wait until it no longer describes."""
    env = _describe_env(bat, name)
    if env is None:
        return
    if env["state"] != "DISABLED":
        bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _poll(lambda: _describe_env(bat, name),
          lambda e: e is None or e["status"] in ("VALID", "INVALID"), f"disable {name}")
    bat.delete_compute_environment(computeEnvironment=name)
    _poll(lambda: _describe_env(bat, name), lambda e: e is None, f"delete {name}")


def _close_queue(bat, name):
    """Disable the queue, delete it once settled and wait until it no longer describes."""
    queue = _describe_queue(bat, name)
    if queue is None:
        return
    if queue["state"] != "DISABLED":
        bat.update_job_queue(jobQueue=name, state="DISABLED")
    _poll(lambda: _describe_queue(bat, name),
          lambda q: q is None or q["status"] in ("VALID", "INVALID"), f"disable {name}")
    bat.delete_job_queue(jobQueue=name)
    _poll(lambda: _describe_queue(bat, name), lambda q: q is None, f"delete {name}")


def _settle_job(bat, job_id):
    """Terminate the job unless it already ended, then wait for its final status."""
    job = _describe_job(bat, job_id)
    if job is None or job["status"] in _TERMINAL:
        return
    bat.terminate_job(jobId=job_id, reason="sim2real teardown")
    _poll(lambda: _describe_job(bat, job_id),
          lambda j: j is None or j["status"] in _TERMINAL, f"end job {job_id}")


def _remove_task_definitions(ecs, family):
    """Remove any ECS task definitions Batch registered under the job definition's family."""
    arns = [
        arn for arn in ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
        if arn.split("/")[-1].split(":")[0] == family
    ]
    for arn in arns:
        ecs.deregister_task_definition(taskDefinition=arn)
    if arns:
        left = ecs.delete_task_definitions(taskDefinitions=arns).get("failures", [])
        if left:
            raise AssertionError(f"task definitions of {family} not removed: {left!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A blank entry anywhere in CancelJobs refuses the whole call with ClientException naming its
    index, so a RUNNABLE job named beside it is not cancelled; without the blank entry it is.
    """
    bat = ctx.client("batch")
    ecs = ctx.client("ecs")

    role_arn = _service_role(ctx)
    env_name = ctx.unique_name("sim2real-behav-blankenv-")
    _open_environment(bat, env_name, role_arn)
    ctx.on_cleanup(lambda: _close_environment(bat, env_name))
    env = _poll(lambda: _describe_env(bat, env_name),
                lambda e: e is not None and e["status"] in ("VALID", "INVALID"), f"create {env_name}")
    assert env["status"] == "VALID", f"the UNMANAGED environment settled as {env['status']!r}"

    queue_name = ctx.unique_name("sim2real-behav-blankq-")
    bat.create_job_queue(
        jobQueueName=queue_name, state="ENABLED", priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": env_name}], tags=dict(_LABEL),
    )
    ctx.on_cleanup(lambda: _close_queue(bat, queue_name))
    queue = _poll(lambda: _describe_queue(bat, queue_name),
                  lambda q: q is not None and q["status"] in ("VALID", "INVALID"), f"create {queue_name}")
    assert queue["status"] == "VALID", f"the job queue settled as {queue['status']!r}"

    family = ctx.unique_name("sim2real-behav-blankdef-")
    revision = bat.register_job_definition(
        jobDefinitionName=family, type="container", tags=dict(_LABEL),
        containerProperties={
            "image": _IMAGE,
            "command": ["true"],
            "resourceRequirements": [{"type": "VCPU", "value": "1"},
                                     {"type": "MEMORY", "value": "512"}],
        },
    )["revision"]
    ctx.on_cleanup(lambda: bat.deregister_job_definition(jobDefinition=f"{family}:{revision}"))
    ctx.on_cleanup(lambda: _remove_task_definitions(ecs, family))

    job_id = bat.submit_job(
        jobName=ctx.unique_name("sim2real-behav-blankjob-"), jobQueue=queue_name,
        jobDefinition=f"{family}:{revision}", tags=dict(_LABEL),
    )["jobId"]
    ctx.on_cleanup(lambda: _settle_job(bat, job_id))
    assert _UUID.fullmatch(job_id), f"SubmitJob answered a jobId of unexpected shape: {job_id!r}"
    queued = _poll(lambda: _describe_job(bat, job_id),
                   lambda j: j is not None and j["status"] in ("RUNNABLE",) + _TERMINAL,
                   "job leaving SUBMITTED")
    assert queued["status"] == "RUNNABLE", (
        f"with no instances behind the queue the job must wait in RUNNABLE, got {queued['status']!r}"
    )

    refused_reasons = ("sim2real refused cancel, blank last", "sim2real refused cancel, blank first")
    for (jobs, index), refused_reason in zip(
        (([job_id, ""], 1), (["   ", job_id], 0)), refused_reasons
    ):
        code, text, request_id = _refusal(
            lambda jobs=jobs, why=refused_reason: bat.cancel_jobs(jobs=jobs, reason=why))
        assert (code, text) == ("ClientException", _blank_message(index, request_id)), (
            f"jobs={jobs!r}: expected ClientException naming index {index} and the request id, "
            f"got {code!r} {text!r}"
        )

    # Several reads spread over a settle period: a refused call that cancelled the job late would
    # show it FAILED, cancelled or carrying that call's reason here.
    for _ in range(6):
        after = _describe_job(bat, job_id)
        assert (
            after["status"] == "RUNNABLE"
            and not after.get("isCancelled")
            and after.get("statusReason") not in refused_reasons
        ), (
            f"a refused call must leave the named job queued; status {after['status']!r}, "
            f"isCancelled {after.get('isCancelled')!r}, statusReason {after.get('statusReason')!r}"
        )
        time.sleep(3)

    reason = "sim2real cancel without a blank entry"
    accepted = bat.cancel_jobs(jobs=[job_id], reason=reason)
    assert (accepted["successful"], accepted["errors"]) == ([job_id], []), (
        f"the same call without the blank entry must accept the job; successful "
        f"{accepted['successful']!r}, errors {accepted['errors']!r}"
    )
    ended = _poll(lambda: _describe_job(bat, job_id),
                  lambda j: j["status"] in _TERMINAL, "cancelled job reaching a final status")
    assert ended["status"] == "FAILED" and ended.get("isCancelled") is True, (
        f"a cancelled RUNNABLE job ends FAILED and cancelled; status {ended['status']!r}, "
        f"isCancelled {ended.get('isCancelled')!r}"
    )
    assert ended.get("statusReason") == reason, (
        f"the cancelled job must carry the CancelJobs reason, got {ended.get('statusReason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
