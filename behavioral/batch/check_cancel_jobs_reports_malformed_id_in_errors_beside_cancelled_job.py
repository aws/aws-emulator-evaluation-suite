"""cancel-jobs-reports-malformed-id-in-errors-beside-cancelled-job."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-jobs-reports-malformed-id-in-errors-beside-cancelled-job"
GROUP = "job-lifecycle"
SERVICES = ["batch"]

_TAG = {"sim2real": "cancel-jobs-errors"}
_SERVICE_POLICY = "AWSBatchServiceRole"
_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "batch.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)
# A job id carrying characters no Batch job id or ARN can hold.
_MALFORMED_ID = "not a job id!"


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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _ce(bat, name):
    found = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _queue(bat, name):
    found = bat.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _job(bat, job_id):
    found = bat.describe_jobs(jobs=[job_id])["jobs"]
    return found[0] if found else None


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-batch-svc-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]

    def drop_role() -> None:
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=_SERVICE_POLICY),
            "NoSuchEntity",
        )()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    iam.put_role_policy(RoleName=name, PolicyName=_SERVICE_POLICY,
                        PolicyDocument=_service_policy_document(ctx))
    return arn


def _create_ce(bat, name: str, role_arn: str) -> str:
    """An UNMANAGED environment with no instances: a submitted job is never placed."""
    for attempt in range(8):
        try:
            return bat.create_compute_environment(
                computeEnvironmentName=name,
                type="UNMANAGED",
                state="ENABLED",
                serviceRole=role_arn,
                tags=dict(_TAG),
            )["computeEnvironmentArn"]
        except ClientError as exc:
            # A new role is not assumable by Batch until IAM propagates it.
            text = exc.response["Error"].get("Message", "").lower()
            if attempt == 7 or "assume" not in text:
                raise
            time.sleep(min(2**attempt, 15))
    raise AssertionError(f"compute environment {name} was never created")


def _delete_ce(bat, name: str) -> None:
    if _ce(bat, name) is None:
        return
    bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _wait_for(
        lambda: _ce(bat, name),
        lambda ce: ce is None or ce["status"] in ("VALID", "INVALID"),
        f"compute environment {name} settled after disable",
        240,
    )
    bat.delete_compute_environment(computeEnvironment=name)
    _wait_for(lambda: _ce(bat, name), lambda ce: ce is None, f"compute environment {name} gone", 240)


def _delete_queue(bat, name: str) -> None:
    if _queue(bat, name) is None:
        return
    bat.update_job_queue(jobQueue=name, state="DISABLED")
    _wait_for(
        lambda: _queue(bat, name),
        lambda q: q is None or q["status"] in ("VALID", "INVALID"),
        f"job queue {name} settled after disable",
        240,
    )
    bat.delete_job_queue(jobQueue=name)
    _wait_for(lambda: _queue(bat, name), lambda q: q is None, f"job queue {name} gone", 240)


def _end_job(bat, job_id: str) -> None:
    """Terminate the job if it is still live, and wait until it is terminal."""
    job = _job(bat, job_id)
    if job is None or job["status"] in ("SUCCEEDED", "FAILED"):
        return
    bat.terminate_job(jobId=job_id, reason="cleanup")
    _wait_for(
        lambda: _job(bat, job_id),
        lambda j: j is None or j["status"] in ("SUCCEEDED", "FAILED"),
        f"job {job_id} terminal",
        240,
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """One CancelJobs call cancels a queued job, counts an unknown well-formed id as successful,
    and reports a malformed id only in errors with ValidationException, its id and its message.
    """
    bat = ctx.client("batch")
    iam = ctx.client("iam")

    role_arn = _make_role(ctx, iam)

    ce_name = ctx.unique_name("sim2real-cj-ce-")
    ce_arn = _create_ce(bat, ce_name, role_arn)
    ctx.on_cleanup(lambda: _delete_ce(bat, ce_name))
    ce = _wait_for(
        lambda: _ce(bat, ce_name),
        lambda c: c is not None and c["status"] in ("VALID", "INVALID"),
        f"compute environment {ce_name} validated",
        240,
    )
    assert ce["status"] == "VALID", (
        f"compute environment status: expected 'VALID', got {ce['status']!r} "
        f"({ce.get('statusReason')!r})"
    )

    queue_name = ctx.unique_name("sim2real-cj-q-")
    bat.create_job_queue(
        jobQueueName=queue_name,
        state="ENABLED",
        priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_arn}],
        tags=dict(_TAG),
    )
    ctx.on_cleanup(lambda: _delete_queue(bat, queue_name))
    queue = _wait_for(
        lambda: _queue(bat, queue_name),
        lambda q: q is not None and q["status"] in ("VALID", "INVALID"),
        f"job queue {queue_name} validated",
        240,
    )
    assert queue["status"] == "VALID", (
        f"job queue status: expected 'VALID', got {queue['status']!r} "
        f"({queue.get('statusReason')!r})"
    )

    jd_name = ctx.unique_name("sim2real-cj-jd-")
    revision = bat.register_job_definition(
        jobDefinitionName=jd_name,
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
    ctx.on_cleanup(
        _teardown(lambda: bat.deregister_job_definition(jobDefinition=f"{jd_name}:{revision}"))
    )

    job_id = bat.submit_job(
        jobName=ctx.unique_name("sim2real-cj-job-"),
        jobQueue=queue_name,
        jobDefinition=f"{jd_name}:{revision}",
        tags=dict(_TAG),
    )["jobId"]
    ctx.on_cleanup(lambda: _end_job(bat, job_id))

    unknown_id = str(uuid.uuid5(uuid.NAMESPACE_URL, ctx.unique_name("sim2real-cj-unknown-")))
    reason = "bulk cancel of queued work"
    resp = bat.cancel_jobs(jobs=[job_id, unknown_id, _MALFORMED_ID], reason=reason)

    assert sorted(resp["successful"]) == sorted([job_id, unknown_id]), (
        f"successful: expected the queued job and the unknown well-formed id (2 ids), got "
        f"{len(resp['successful'])} id(s); malformed id listed: "
        f"{_MALFORMED_ID in resp['successful']!r}; errors {resp['errors']!r}"
    )
    assert len(resp["errors"]) == 1, (
        f"errors: expected exactly one entry, for the malformed id, got {resp['errors']!r}"
    )
    entry = resp["errors"][0]
    assert entry["job"] == _MALFORMED_ID, (
        f"errors[0].job: expected {_MALFORMED_ID!r}, got {entry['job']!r}"
    )
    expected = (
        "ValidationException",
        f"Provided name {_MALFORMED_ID} is not supported pattern[a-zA-Z_0-9-]{{1,128}}",
    )
    assert (entry["code"], entry["message"]) == expected, (
        f"errors[0] code and message: expected {expected!r}, "
        f"got {(entry['code'], entry['message'])!r}"
    )

    job = _wait_for(
        lambda: _job(bat, job_id),
        lambda j: j is not None and j["status"] in ("SUCCEEDED", "FAILED"),
        f"cancelled job {job_id} terminal",
        240,
    )
    assert job["status"] == "FAILED", (
        f"cancelled job status: expected 'FAILED', got {job['status']!r}"
    )
    assert job.get("statusReason") == reason, (
        f"cancelled job statusReason: expected {reason!r}, got {job.get('statusReason')!r}"
    )
    assert "startedAt" not in job, (
        f"a job cancelled before placement never starts; startedAt is {job.get('startedAt')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
