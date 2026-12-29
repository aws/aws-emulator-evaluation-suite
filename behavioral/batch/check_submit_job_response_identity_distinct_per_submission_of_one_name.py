"""submit-job-response-identity-distinct-per-submission-of-one-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'submit-job-response-identity-distinct-per-submission-of-one-name'
GROUP = 'job-submission'
SERVICES = ['batch']

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TASK_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# Only what a Fargate job's log driver would call; no job here is ever placed.
_LOG_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                   "Resource": "*"}],
}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx, iam, label: str) -> str:
    name = ctx.unique_name("sim2real-behav-jobexec-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TASK_TRUST),
                          Tags=[{"Key": "sim2real", "Value": label}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="job-logs", PolicyDocument=json.dumps(_LOG_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="job-logs"),
                             "NoSuchEntity"))
    return arn


def _wait(ctx, read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the deadline passes."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} at the deadline")
        time.sleep(2)


def _environment(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _queue(batch, name: str):
    found = batch.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _settled(item) -> bool:
    return item is None or item["status"] in ("VALID", "INVALID")


def _remove_environment(ctx, batch, name: str) -> None:
    """Disable, then delete the environment once settled, and wait until it no longer reads."""
    ce = _wait(ctx, lambda: _environment(batch, name), _settled, "environment settling", 300.0)
    if ce is None:
        return
    if ce["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _wait(ctx, lambda: _environment(batch, name), _settled, "environment disabling", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _wait(ctx, lambda: _environment(batch, name), lambda c: c is None, "environment deletion", 600.0)


def _remove_queue(ctx, batch, name: str) -> None:
    """Disable, then delete the queue, and wait until it no longer reads."""
    q = _wait(ctx, lambda: _queue(batch, name), _settled, "queue settling", 300.0)
    if q is None:
        return
    if q["state"] != "DISABLED":
        batch.update_job_queue(jobQueue=name, state="DISABLED")
        _wait(ctx, lambda: _queue(batch, name),
              lambda x: x is None or (x["state"] == "DISABLED" and _settled(x)), "queue disabling", 300.0)
    batch.delete_job_queue(jobQueue=name)
    _wait(ctx, lambda: _queue(batch, name), lambda x: x is None, "queue deletion", 600.0)


def _end_job(ctx, batch, job_id: str) -> None:
    """Terminate the job and wait for it to reach FAILED, or to age out of DescribeJobs."""
    batch.terminate_job(jobId=job_id, reason="check teardown")
    _wait(ctx, lambda: batch.describe_jobs(jobs=[job_id])["jobs"],
          lambda js: not js or js[0]["status"] in ("FAILED", "SUCCEEDED"), "job termination", 180.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SubmitJob answers jobArn, jobName and jobId; the name is echoed, not an identity: two
    submissions of one name get distinct ids and ARNs, each read back by DescribeJobs and ListJobs.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_SubmitJob.html
    """
    batch = ctx.client("batch")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-behav-")
    net = ctx.network()
    exec_role = _execution_role(ctx, iam, label)

    ce_name = ctx.unique_name("sim2real-behav-ce-")
    ctx.on_cleanup(lambda: _remove_environment(ctx, batch, ce_name), holds_earlier=True)
    ce_arn = batch.create_compute_environment(
        computeEnvironmentName=ce_name, type="MANAGED", state="ENABLED",
        computeResources={"type": "FARGATE", "maxvCpus": 1, "subnets": net.subnet_ids,
                          "securityGroupIds": [net.security_group_id]},
        tags={"sim2real": label},
    )["computeEnvironmentArn"]
    assert ce_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{ce_name}", (
        f"computeEnvironmentArn is not built from the region, account and name; got {len(ce_arn)} chars"
    )
    ce = _wait(ctx, lambda: _environment(batch, ce_name),
               lambda c: c is not None and _settled(c), "environment validation", 300.0)
    assert ce["status"] == "VALID", f"environment status {ce['status']!r}: {ce.get('statusReason')!r}"
    # Disabled before any queue exists: the queue accepts jobs, but nothing is placed or run.
    batch.update_compute_environment(computeEnvironment=ce_name, state="DISABLED")
    ce = _wait(ctx, lambda: _environment(batch, ce_name),
               lambda c: c is not None and c["state"] == "DISABLED" and _settled(c), "environment disabling", 300.0)
    assert ce["status"] == "VALID", f"disabled environment status {ce['status']!r}: {ce.get('statusReason')!r}"

    queue_name = ctx.unique_name("sim2real-behav-jq-")
    ctx.on_cleanup(lambda: _remove_queue(ctx, batch, queue_name), holds_earlier=True)
    queue_arn = batch.create_job_queue(
        jobQueueName=queue_name, state="ENABLED", priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_arn}],
        tags={"sim2real": label},
    )["jobQueueArn"]
    assert queue_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:job-queue/{queue_name}", (
        f"jobQueueArn is not built from the region, account and name; got {len(queue_arn)} chars"
    )
    q = _wait(ctx, lambda: _queue(batch, queue_name),
              lambda x: x is not None and _settled(x), "queue validation", 300.0)
    assert q["status"] == "VALID", f"queue status {q['status']!r}: {q.get('statusReason')!r}"

    jd_name = ctx.unique_name("sim2real-behav-jd-")
    jd_arn = batch.register_job_definition(
        jobDefinitionName=jd_name, type="container", platformCapabilities=["FARGATE"],
        containerProperties={
            "image": _IMAGE, "command": ["true"], "executionRoleArn": exec_role,
            "resourceRequirements": [{"type": "VCPU", "value": "0.25"}, {"type": "MEMORY", "value": "512"}],
        },
        tags={"sim2real": label},
    )["jobDefinitionArn"]
    ctx.on_cleanup(lambda a=jd_arn: batch.deregister_job_definition(jobDefinition=a))
    assert jd_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/{jd_name}:1", (
        f"jobDefinitionArn is not the revision-1 ARN built from the region, account and name; "
        f"got {len(jd_arn)} chars"
    )

    job_name = ctx.unique_name("sim2real-behav-job-")
    answers = []
    for _ in range(2):
        resp = batch.submit_job(jobName=job_name, jobQueue=queue_name, jobDefinition=jd_arn,
                                tags={"sim2real": label})
        ctx.on_cleanup(lambda j=resp["jobId"]: _end_job(ctx, batch, j))
        answers.append(resp)

    for resp in answers:
        body = {k: v for k, v in resp.items() if k != "ResponseMetadata"}
        assert set(body) == {"jobArn", "jobName", "jobId"}, f"SubmitJob answered the members {sorted(body)!r}"
        assert body["jobName"] == job_name, f"jobName echoed as {body['jobName']!r}, sent {job_name!r}"
        assert _UUID.fullmatch(body["jobId"]), f"jobId has the shape {len(body['jobId'])} chars, not a UUID"
        expected_arn = f"arn:aws:batch:{ctx.region}:{ctx.account}:job/{body['jobId']}"
        assert body["jobArn"] == expected_arn, (
            f"jobArn is not the job ARN built from the region, account and jobId; "
            f"got {len(body['jobArn'])} chars ending {body['jobArn'][-40:]!r}"
        )
    ids = [r["jobId"] for r in answers]
    arns = {r["jobArn"] for r in answers}
    assert len(set(ids)) == 2 and len(arns) == 2, (
        f"two submissions of one name returned {len(set(ids))} distinct ids and {len(arns)} distinct ARNs"
    )

    described = _wait(ctx, lambda: batch.describe_jobs(jobs=ids)["jobs"],
                      lambda js: {j["jobId"] for j in js} == set(ids), "DescribeJobs of both ids", 60.0)
    for job in described:
        assert job["jobName"] == job_name, f"DescribeJobs read jobName {job['jobName']!r}"
        assert job["jobArn"] in arns, "DescribeJobs read a jobArn SubmitJob never returned"
        assert job["jobQueue"] == queue_arn, "DescribeJobs read the job in a queue other than the one created"

    def listed():
        found = set()
        pages = batch.get_paginator("list_jobs").paginate(
            jobQueue=queue_name, filters=[{"name": "JOB_NAME", "values": [job_name]}])
        for page in pages:
            found |= {j["jobArn"] for j in page["jobSummaryList"] if j["jobName"] == job_name}
        return found

    seen = _wait(ctx, listed, lambda s: s == arns, "ListJobs by the shared name", 60.0)
    assert seen == arns, f"ListJobs by name listed {len(seen)} of the 2 submissions"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
