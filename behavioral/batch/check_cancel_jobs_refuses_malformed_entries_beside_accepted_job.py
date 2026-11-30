"""cancel-jobs-refuses-malformed-entries-beside-accepted-job."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-jobs-refuses-malformed-entries-beside-accepted-job"
GROUP = "job-lifecycle"
SERVICES = ["batch"]

_TAG = {"sim2real": CHECK}
_SERVICE_POLICY = "AWSBatchServiceRole"
_ID_PATTERN = "[a-zA-Z_0-9-]{1,128}"
_JOB_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SETTLE_S = 240
_GONE_S = 240


def _service_policy_document(ctx) -> str:
    """The statements of the AWS-managed AWSBatchServiceRole policy, as an inline policy."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AWSBatchPolicyStatement1",
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeAccountAttributes",
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstanceAttribute",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeKeyPairs",
                    "ec2:DescribeImages",
                    "ec2:DescribeImageAttribute",
                    "ec2:DescribeSpotInstanceRequests",
                    "ec2:DescribeSpotFleetInstances",
                    "ec2:DescribeSpotFleetRequests",
                    "ec2:DescribeSpotPriceHistory",
                    "ec2:DescribeSpotFleetRequestHistory",
                    "ec2:DescribeVpcClassicLink",
                    "ec2:DescribeLaunchTemplateVersions",
                    "ec2:CreateLaunchTemplate",
                    "ec2:DeleteLaunchTemplate",
                    "ec2:RequestSpotFleet",
                    "ec2:CancelSpotFleetRequests",
                    "ec2:ModifySpotFleetRequest",
                    "ec2:TerminateInstances",
                    "ec2:RunInstances",
                    "autoscaling:DescribeAccountLimits",
                    "autoscaling:DescribeAutoScalingGroups",
                    "autoscaling:DescribeLaunchConfigurations",
                    "autoscaling:DescribeAutoScalingInstances",
                    "autoscaling:DescribeScalingActivities",
                    "autoscaling:CreateLaunchConfiguration",
                    "autoscaling:CreateAutoScalingGroup",
                    "autoscaling:UpdateAutoScalingGroup",
                    "autoscaling:SetDesiredCapacity",
                    "autoscaling:DeleteLaunchConfiguration",
                    "autoscaling:DeleteAutoScalingGroup",
                    "autoscaling:CreateOrUpdateTags",
                    "autoscaling:SuspendProcesses",
                    "autoscaling:PutNotificationConfiguration",
                    "autoscaling:TerminateInstanceInAutoScalingGroup",
                    "ecs:DescribeClusters",
                    "ecs:DescribeContainerInstances",
                    "ecs:DescribeTaskDefinition",
                    "ecs:DescribeTasks",
                    "ecs:ListAccountSettings",
                    "ecs:ListClusters",
                    "ecs:ListContainerInstances",
                    "ecs:ListTaskDefinitionFamilies",
                    "ecs:ListTaskDefinitions",
                    "ecs:ListTasks",
                    "ecs:CreateCluster",
                    "ecs:DeleteCluster",
                    "ecs:RegisterTaskDefinition",
                    "ecs:DeregisterTaskDefinition",
                    "ecs:RunTask",
                    "ecs:StartTask",
                    "ecs:StopTask",
                    "ecs:UpdateCluster",
                    "ecs:UpdateContainerAgent",
                    "ecs:DeregisterContainerInstance",
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "logs:DescribeLogGroups",
                    "iam:GetInstanceProfile",
                    "iam:GetRole"
                ],
                "Resource": "*"
            },
            {
                "Sid": "AWSBatchPolicyStatement2",
                "Effect": "Allow",
                "Action": "ecs:TagResource",
                "Resource": [
                    "arn:aws:ecs:*:*:task/*_Batch_*"
                ]
            },
            {
                "Sid": "AWSBatchPolicyStatement3",
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": [
                    "*"
                ],
                "Condition": {
                    "StringEquals": {
                        "iam:PassedToService": [
                            "ec2.amazonaws.com",
                            "ec2.amazonaws.com.cn",
                            "ecs-tasks.amazonaws.com"
                        ]
                    }
                }
            },
            {
                "Sid": "AWSBatchPolicyStatement4",
                "Effect": "Allow",
                "Action": "iam:CreateServiceLinkedRole",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "iam:AWSServiceName": [
                            "spot.amazonaws.com",
                            "spotfleet.amazonaws.com",
                            "autoscaling.amazonaws.com",
                            "ecs.amazonaws.com"
                        ]
                    }
                }
            },
            {
                "Sid": "AWSBatchPolicyStatement5",
                "Effect": "Allow",
                "Action": [
                    "ec2:CreateTags"
                ],
                "Resource": [
                    "*"
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:CreateAction": "RunInstances"
                    }
                }
            }
        ]
    }).replace("arn:aws:", f"arn:{partition}:")


def _refusal_message(job_id):
    return f"Provided name {job_id} is not supported pattern{_ID_PATTERN}"


def _teardown(undo, *not_found):
    """Run undo(); only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what, budget_s):
    """Read until done(value) holds; raise with the last value once budget_s is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _one(items):
    return items[0] if items else None


def _env(bat, name):
    return _one(bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"])


def _queue(bat, name):
    return _one(bat.describe_job_queues(jobQueues=[name])["jobQueues"])


def _job(bat, job_id):
    return _one(bat.describe_jobs(jobs=[job_id])["jobs"])


def _make_service_role(ctx):
    """A role the Batch service assumes to manage the compute environment."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-batchsvc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "batch.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole must answer the role ARN in this account under its name; got {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName=_SERVICE_POLICY,
                        PolicyDocument=_service_policy_document(ctx))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=_SERVICE_POLICY),
            "NoSuchEntity",
        )
    )
    return arn


def _create_env(bat, name, role_arn):
    """Create an UNMANAGED environment, retrying while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return bat.create_compute_environment(
                computeEnvironmentName=name,
                type="UNMANAGED",
                state="ENABLED",
                serviceRole=role_arn,
                tags=dict(_TAG),
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ClientException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable: the create loop always returns or raises")


def _drop_env(bat, name):
    """Disable, delete, then wait until the environment no longer describes."""
    current = _env(bat, name)
    if current is None:
        return
    if current.get("state") != "DISABLED":
        bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _wait_for(lambda: _env(bat, name), lambda e: e is None or e["status"] in ("VALID", "INVALID"),
              f"environment {name} settling after disable", _SETTLE_S)
    bat.delete_compute_environment(computeEnvironment=name)
    _wait_for(lambda: _env(bat, name), lambda e: e is None, f"environment {name} deleted", _GONE_S)


def _drop_queue(bat, name):
    """Disable, delete, then wait until the queue no longer describes."""
    current = _queue(bat, name)
    if current is None:
        return
    if current.get("state") != "DISABLED":
        bat.update_job_queue(jobQueue=name, state="DISABLED")
    _wait_for(lambda: _queue(bat, name), lambda q: q is None or q["status"] in ("VALID", "INVALID"),
              f"queue {name} settling after disable", _SETTLE_S)
    bat.delete_job_queue(jobQueue=name)
    _wait_for(lambda: _queue(bat, name), lambda q: q is None, f"queue {name} deleted", _GONE_S)


def _finish_job(bat, job_id):
    """Terminate the job unless already final, and wait until it is SUCCEEDED or FAILED."""
    current = _job(bat, job_id)
    if current is None or current["status"] in ("SUCCEEDED", "FAILED"):
        return
    bat.terminate_job(jobId=job_id, reason="sim2real cleanup")
    _wait_for(lambda: _job(bat, job_id), lambda j: j is None or j["status"] in ("SUCCEEDED", "FAILED"),
              f"job {job_id} final before queue removal", _SETTLE_S)


def _drop_task_definitions(ecs, family):
    """Deregister, then delete, the ECS task definitions Batch registered for a job definition's
    family on submission; DeregisterJobDefinition leaves them in place."""
    listed = ecs.list_task_definitions(familyPrefix=family, status="ACTIVE")["taskDefinitionArns"]
    owned = [arn for arn in listed if arn.rsplit("/", 1)[1].rsplit(":", 1)[0] == family]
    for arn in owned:
        ecs.deregister_task_definition(taskDefinition=arn)
    if owned:
        failures = ecs.delete_task_definitions(taskDefinitions=owned).get("failures", [])
        if failures:
            raise AssertionError(f"ECS task definitions for {family} not deleted: {failures!r}")


def _submit_parked(ctx, bat, queue, definition):
    """Submit a job and wait until it waits in RUNNABLE on capacity that never registers."""
    job_id = bat.submit_job(
        jobName=ctx.unique_name("sim2real-behav-job-"),
        jobQueue=queue,
        jobDefinition=definition,
        tags=dict(_TAG),
    )["jobId"]
    ctx.on_cleanup(lambda: _finish_job(bat, job_id))
    assert _JOB_ID_SHAPE.fullmatch(job_id), f"SubmitJob must answer a UUID jobId; got {job_id!r}"
    parked = _wait_for(lambda: _job(bat, job_id),
                       lambda j: j is not None and j["status"] in ("RUNNABLE", "FAILED", "SUCCEEDED"),
                       f"job {job_id} leaving SUBMITTED", _SETTLE_S)
    assert parked["status"] == "RUNNABLE", (
        f"a job on a queue whose only environment registers no instances must wait in RUNNABLE, "
        f"got {parked['status']!r}"
    )
    return job_id


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelJobs refuses each malformed id in errors, keyed by that id, while it still cancels the
    real RUNNABLE job named in the same call; an unnamed job stays RUNNABLE until cancelled itself.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_CancelJobs.html
    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_CancelJobsErrorDetail.html
    """
    bat = ctx.client("batch")

    role_arn = _make_service_role(ctx)
    env_name = ctx.unique_name("sim2real-behav-ce-")
    env_arn = _create_env(bat, env_name, role_arn)["computeEnvironmentArn"]
    ctx.on_cleanup(lambda: _drop_env(bat, env_name))
    expected_env_arn = (
        f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{env_name}"
    )
    assert env_arn == expected_env_arn, (
        f"CreateComputeEnvironment must answer the environment's ARN {expected_env_arn!r}; "
        f"got {env_arn!r}"
    )
    env = _wait_for(lambda: _env(bat, env_name),
                    lambda e: e is not None and e["status"] in ("VALID", "INVALID"),
                    f"environment {env_name} validating", _SETTLE_S)
    assert env["status"] == "VALID", f"the UNMANAGED environment ended {env['status']!r}"

    queue_name = ctx.unique_name("sim2real-behav-jq-")
    bat.create_job_queue(
        jobQueueName=queue_name,
        state="ENABLED",
        priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": env_arn}],
        tags=dict(_TAG),
    )
    ctx.on_cleanup(lambda: _drop_queue(bat, queue_name))
    queue = _wait_for(lambda: _queue(bat, queue_name),
                      lambda q: q is not None and q["status"] in ("VALID", "INVALID"),
                      f"queue {queue_name} validating", _SETTLE_S)
    assert queue["status"] == "VALID", f"the job queue ended {queue['status']!r}"

    def_name = ctx.unique_name("sim2real-behav-jd-")
    revision = bat.register_job_definition(
        jobDefinitionName=def_name,
        type="container",
        containerProperties={
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "command": ["true"],
            "resourceRequirements": [
                {"type": "VCPU", "value": "1"},
                {"type": "MEMORY", "value": "256"},
            ],
        },
        tags=dict(_TAG),
    )["revision"]
    definition = f"{def_name}:{revision}"
    ctx.on_cleanup(lambda: bat.deregister_job_definition(jobDefinition=definition))
    ecs = ctx.client("ecs")
    ctx.on_cleanup(lambda: _drop_task_definitions(ecs, def_name))

    target = _submit_parked(ctx, bat, queue_name, definition)
    bystander = _submit_parked(ctx, bat, queue_name, definition)

    spaced = "sim2real cancel probe"
    too_long = "sim2real-" + "z" * 120
    assert len(too_long) == 129, f"the over-length id must be 129 characters, is {len(too_long)}"
    reason = ctx.unique_name("sim2real-mixed-cancel-")

    mixed = bat.cancel_jobs(jobs=[spaced, target, too_long], reason=reason)
    assert mixed["successful"] == [target], (
        f"only the real job may be accepted; successful={mixed['successful']!r}"
    )
    refused = {e["job"]: (e["code"], e["message"]) for e in mixed["errors"]}
    assert len(mixed["errors"]) == 2, f"expected one errors entry per malformed id, got {mixed['errors']!r}"
    assert refused == {
        spaced: ("ValidationException", _refusal_message(spaced)),
        too_long: ("ValidationException", _refusal_message(too_long)),
    }, f"each malformed id must be refused under its own id with its own message; got {refused!r}"

    cancelled = _wait_for(lambda: _job(bat, target), lambda j: j["status"] == "FAILED",
                          f"accepted job {target} reaching FAILED", _SETTLE_S)
    assert cancelled.get("isCancelled") is True, (
        f"the accepted job must read back as cancelled, isCancelled={cancelled.get('isCancelled')!r}"
    )
    assert reason in (cancelled.get("statusReason") or ""), (
        f"the accepted job's statusReason must carry the call's reason; got "
        f"{cancelled.get('statusReason')!r}"
    )

    untouched = _job(bat, bystander)
    assert untouched["status"] == "RUNNABLE" and not untouched.get("isCancelled"), (
        f"a job no entry named must stay RUNNABLE and uncancelled; got status="
        f"{untouched['status']!r} isCancelled={untouched.get('isCancelled')!r}"
    )

    clean = bat.cancel_jobs(jobs=[bystander], reason=reason)
    assert clean["successful"] == [bystander] and clean["errors"] == [], (
        f"a call naming only a real job must accept it and refuse nothing; got "
        f"successful={clean['successful']!r} errors={clean['errors']!r}"
    )
    after = _wait_for(lambda: _job(bat, bystander), lambda j: j["status"] == "FAILED",
                      f"job {bystander} reaching FAILED", _SETTLE_S)
    assert after.get("isCancelled") is True, (
        f"the second job must read back as cancelled, isCancelled={after.get('isCancelled')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
