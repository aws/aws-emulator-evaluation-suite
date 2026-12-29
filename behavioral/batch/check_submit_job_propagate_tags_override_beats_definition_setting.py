"""submit-job-propagate-tags-override-beats-definition-setting."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-job-propagate-tags-override-beats-definition-setting"
GROUP = "data-plane"
SERVICES = ["batch"]

# AWS-published Amazon Linux 2023 image, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TERMINAL = ("SUCCEEDED", "FAILED")
_JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _tag_map(ctx) -> dict:
    return {"sim2real": CHECK, "sim2real:run": ctx.unique_name("r")}


def _wait(read, done, *, budget_s: float, what: str):
    """Read until done(value); backs off from 2 s to 15 s and raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(30.0, min(cap, left - 120.0))


def _ce(bat, name):
    found = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _queue(bat, name):
    found = bat.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _job(bat, job_id):
    found = bat.describe_jobs(jobs=[job_id])["jobs"]
    return found[0] if found else None


def _gone(item) -> bool:
    return item is None or item.get("status") == "DELETED"


def _drop_queue(bat, name):
    """Disable, then delete the queue, and wait until it no longer reads back."""
    q = _queue(bat, name)
    if _gone(q):
        return
    if q["state"] != "DISABLED":
        bat.update_job_queue(jobQueue=name, state="DISABLED")
    _wait(lambda: _queue(bat, name), lambda v: _gone(v) or v["status"] in ("VALID", "INVALID"),
          budget_s=240, what=f"queue {name} settled after disable")
    bat.delete_job_queue(jobQueue=name)
    _wait(lambda: _queue(bat, name), _gone, budget_s=300, what=f"queue {name} deleted")


def _drop_ce(bat, name):
    """Disable, then delete the compute environment, and wait until it no longer reads back."""
    ce = _ce(bat, name)
    if _gone(ce):
        return
    if ce["state"] != "DISABLED":
        bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _wait(lambda: _ce(bat, name), lambda v: _gone(v) or v["status"] in ("VALID", "INVALID"),
          budget_s=240, what=f"compute environment {name} settled after disable")
    bat.delete_compute_environment(computeEnvironment=name)
    _wait(lambda: _ce(bat, name), _gone, budget_s=420, what=f"compute environment {name} deleted")


def _stop_jobs(bat, job_ids):
    """Terminate any job not yet finished and wait for every one to reach a terminal status."""
    for jid in job_ids:
        j = _job(bat, jid)
        if j is not None and j["status"] not in _TERMINAL:
            bat.terminate_job(jobId=jid, reason="cleanup")
    for jid in job_ids:
        _wait(lambda jid=jid: _job(bat, jid), lambda v: v is None or v["status"] in _TERMINAL,
              budget_s=300, what=f"job {jid} terminal before its queue is removed")


def _drop_task_definitions(bat, ecs, cluster, job_ids):
    """Remove the ECS task definitions the jobs' attempts ran from."""
    arns = set()
    for jid in job_ids:
        for attempt in (_job(bat, jid) or {}).get("attempts") or []:
            task_arn = attempt.get("container", {}).get("taskArn")
            if task_arn:
                tasks = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"]
                arns.update(t["taskDefinitionArn"] for t in tasks)
    for arn in sorted(arns):
        td = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
        if td["status"] == "ACTIVE":
            ecs.deregister_task_definition(taskDefinition=arn)
        if td["status"] != "DELETE_IN_PROGRESS":
            failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures") or []
            assert not failures, f"DeleteTaskDefinitions refused a task definition: {failures!r}"


def _drop_role(iam, name, policy):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_log_group(logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """propagateTags on SubmitJob overrides the job definition's setting: a job that sets it True
    under a definition without it tags its ECS task, and False under a definition with it does not.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/job_definition_parameters.html
    """
    bat = ctx.client("batch")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    net = ctx.network()
    tag_map = _tag_map(ctx)
    job_ids: list[str] = []

    log_group = ctx.unique_name("sim2real-batch-ptag-")
    logs.create_log_group(logGroupName=log_group, tags=tag_map)
    ctx.on_cleanup(lambda: _drop_log_group(logs, log_group))

    role = ctx.unique_name("sim2real-batch-ptag-exec-")
    policy = "write-job-logs"
    created_role = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": k, "Value": v} for k, v in tag_map.items()],
    )["Role"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    role_arn = created_role["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN that is not this account's role {role!r}: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}:*",
            }],
        }),
    )

    ce_name = ctx.unique_name("sim2real-batch-ptag-ce-")
    ce_arn = bat.create_compute_environment(
        computeEnvironmentName=ce_name,
        type="MANAGED",
        state="ENABLED",
        computeResources={
            "type": "FARGATE",
            "maxvCpus": 1,
            "subnets": list(net.subnet_ids),
            "securityGroupIds": [net.security_group_id],
        },
        tags=tag_map,
    )["computeEnvironmentArn"]
    ctx.on_cleanup(lambda: _drop_ce(bat, ce_name))
    ce_pattern = (rf"arn:[^:]+:batch:{re.escape(ctx.region)}:{ctx.account}:"
                  rf"compute-environment/{re.escape(ce_name)}")
    assert re.fullmatch(ce_pattern, ce_arn), (
        f"CreateComputeEnvironment returned an ARN that is not {ce_name!r} here: {ce_arn!r}"
    )
    ce = _wait(lambda: _ce(bat, ce_name), lambda v: v is not None and v["status"] in ("VALID", "INVALID"),
               budget_s=_budget(ctx, 300), what="compute environment created")
    cluster = ce.get("ecsClusterArn")
    ctx.on_cleanup(lambda: _drop_task_definitions(bat, ecs, cluster, job_ids))
    assert ce["status"] == "VALID", f"compute environment status {ce['status']!r}: {ce.get('statusReason')!r}"
    cluster_pattern = rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:cluster/([A-Za-z0-9_-]+)"
    cluster_match = re.fullmatch(cluster_pattern, cluster or "")
    assert cluster_match, f"the compute environment's ecsClusterArn is not a cluster ARN: {cluster!r}"

    queue = ctx.unique_name("sim2real-batch-ptag-q-")
    bat.create_job_queue(
        jobQueueName=queue,
        state="ENABLED",
        priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_arn}],
        tags=tag_map,
    )
    ctx.on_cleanup(lambda: _drop_queue(bat, queue), holds_earlier=True)
    q = _wait(lambda: _queue(bat, queue), lambda v: v is not None and v["status"] in ("VALID", "INVALID"),
              budget_s=_budget(ctx, 300), what="job queue created")
    assert q["status"] == "VALID", f"job queue status {q['status']!r}: {q.get('statusReason')!r}"

    def register(propagate: bool, marker: str) -> str:
        kwargs = {"propagateTags": True} if propagate else {}
        name = ctx.unique_name("sim2real-batch-ptag-jd-")
        resp = bat.register_job_definition(
            jobDefinitionName=name,
            type="container",
            platformCapabilities=["FARGATE"],
            containerProperties={
                "image": _IMAGE,
                "command": ["sh", "-c", "exit 0"],
                "executionRoleArn": role_arn,
                "resourceRequirements": [{"type": "VCPU", "value": "0.25"},
                                         {"type": "MEMORY", "value": "512"}],
                "networkConfiguration": {"assignPublicIp": "ENABLED"},
                "logConfiguration": {"logDriver": "awslogs", "options": {
                    "awslogs-group": log_group, "awslogs-region": ctx.region,
                    "awslogs-stream-prefix": "job"}},
            },
            tags={**tag_map, "probe-definition": marker},
            **kwargs,
        )
        ref = f"{resp['jobDefinitionName']}:{resp['revision']}"
        ctx.on_cleanup(lambda r=ref: bat.deregister_job_definition(jobDefinition=r))
        assert resp["jobDefinitionName"] == name, (
            f"RegisterJobDefinition named the definition {resp['jobDefinitionName']!r}, not {name!r}"
        )
        assert isinstance(resp["revision"], int) and resp["revision"] >= 1, (
            f"RegisterJobDefinition returned revision {resp['revision']!r}, not a positive integer"
        )
        return ref

    jd_without = register(False, "definition-without-flag")
    jd_with = register(True, "definition-with-flag")

    ctx.on_cleanup(lambda: _stop_jobs(bat, job_ids), holds_earlier=True)
    on_id = bat.submit_job(
        jobName=ctx.unique_name("turned-on-"), jobQueue=queue, jobDefinition=jd_without,
        propagateTags=True, tags={**tag_map, "probe-job": "job-turned-on"},
    )["jobId"]
    job_ids.append(on_id)
    assert _JOB_ID.fullmatch(on_id), f"SubmitJob returned a non-UUID jobId {on_id!r}"
    off_id = bat.submit_job(
        jobName=ctx.unique_name("turned-off-"), jobQueue=queue, jobDefinition=jd_with,
        propagateTags=False, tags={**tag_map, "probe-job": "job-turned-off"},
    )["jobId"]
    job_ids.append(off_id)
    assert _JOB_ID.fullmatch(off_id), f"SubmitJob returned a non-UUID jobId {off_id!r}"

    finished = {}
    for jid in (on_id, off_id):
        finished[jid] = _wait(lambda jid=jid: _job(bat, jid),
                              lambda v: v is not None and v["status"] in _TERMINAL,
                              budget_s=_budget(ctx, 1200), what=f"job {jid} finished")

    def task_tags(jid):
        job = finished[jid]
        assert job["status"] == "SUCCEEDED", (
            f"job ended {job['status']!r} ({job.get('statusReason')!r}), expected SUCCEEDED"
        )
        task_arn = job["container"]["taskArn"]
        task_pattern = (rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"task/{re.escape(cluster_match.group(1))}/[0-9a-f]{{32}}")
        assert re.fullmatch(task_pattern, task_arn), (
            f"the job's container taskArn is not a task ARN in its compute environment's cluster: "
            f"{task_arn!r}"
        )
        tasks = ecs.describe_tasks(cluster=cluster, tasks=[task_arn], include=["TAGS"])["tasks"]
        assert len(tasks) == 1, f"DescribeTasks returned {len(tasks)} tasks for the job's one task"
        return {t["key"]: t["value"] for t in tasks[0].get("tags") or []}

    on_tags = task_tags(on_id)
    off_tags = task_tags(off_id)
    probe_keys = ("probe-definition", "probe-job")
    on_probe = {k: on_tags.get(k) for k in probe_keys}
    assert on_probe == {"probe-definition": "definition-without-flag", "probe-job": "job-turned-on"}, (
        f"propagateTags=True on SubmitJob should copy the definition's and the job's tags onto "
        f"the ECS task although the definition does not set it; the task carries {on_probe!r}"
    )
    leaked = {k: off_tags[k] for k in probe_keys if k in off_tags}
    assert leaked == {}, (
        f"propagateTags=False on SubmitJob should keep every tag off the ECS task although the "
        f"definition sets it; the task carries {leaked!r}"
    )
    assert finished[on_id]["propagateTags"] is True, (
        f"DescribeJobs reports propagateTags {finished[on_id].get('propagateTags')!r} for the job "
        f"submitted with True"
    )
    assert finished[off_id]["propagateTags"] is False, (
        f"DescribeJobs reports propagateTags {finished[off_id].get('propagateTags')!r} for the job "
        f"submitted with False"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
