"""create-deployment-non-thing-target-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-non-thing-target-arn-rejected"
GROUP = "validation"
SERVICES = ["greengrassv2", "iot"]

_TARGET_PATTERN = "arn:[^:]*:iot:[^:]*:[0-9]+:(thing|thinggroup)/.+"
_TAG = {"sim2real": "ggv2-target-form"}


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, response keys {sorted(out)!r}")


def _deployments_for(ggv2, target_arn):
    found = []
    for page in ggv2.get_paginator("list_deployments").paginate(historyFilter="ALL"):
        found += [d for d in page["deployments"] if d.get("targetArn") == target_arn]
    return found


def _retire(ggv2, iot, deployment_id, job_id):
    """Cancel and delete the deployment, then wait until its IoT job is gone or being deleted."""
    try:
        ggv2.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    delay = 1.0
    for attempt in range(8):
        try:
            ggv2.delete_deployment(deploymentId=deployment_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            # the delete is refused until the cancel has settled
            if code not in ("ConflictException", "ValidationException") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 4.0)
    deadline = time.monotonic() + 20
    while True:
        try:
            status = iot.describe_job(jobId=job_id)["job"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETION_IN_PROGRESS" or time.monotonic() > deadline:
            if status != "DELETION_IN_PROGRESS":
                raise AssertionError(f"IoT job of the deleted deployment still {status!r}")
            return
        time.sleep(2)


def _drop(call, *gone):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """A deployment target that is an IoT ARN of another resource type (a policy) is refused by its
    pattern and nothing is deployed to it, while the same request naming a thing group is accepted
    and backed by an IoT continuous job that targets exactly that group.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    policy_name = ctx.unique_name("sim2real-xsvc-ggpol-")
    policy_arn = iot.create_policy(
        policyName=policy_name,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": "iot:Connect", "Resource": "*"}],
        }),
        tags=[{"Key": "sim2real", "Value": "ggv2-target-form"}],
    )["policyArn"]
    ctx.on_cleanup(_drop(lambda: iot.delete_policy(policyName=policy_name), "ResourceNotFoundException"))

    group_name = ctx.unique_name("sim2real-xsvc-ggtg-")
    group_arn = iot.create_thing_group(
        thingGroupName=group_name, tags=[{"Key": "sim2real", "Value": "ggv2-target-form"}]
    )["thingGroupArn"]
    ctx.on_cleanup(_drop(lambda: iot.delete_thing_group(thingGroupName=group_name),
                         "ResourceNotFoundException"))

    deployment_name = ctx.unique_name("sim2real-xsvc-ggdep-")
    got = _refusal(lambda: ggv2.create_deployment(
        targetArn=policy_arn, deploymentName=deployment_name, tags=_TAG))
    code, message = got
    assert code == "ValidationException", f"a policy ARN as targetArn gave code {code!r}"
    # the rejected value sits between these two run-independent parts of the message
    assert message.startswith("1 validation error detected: Value '") and message.endswith(
        "' at 'targetArn' failed to satisfy constraint: Member must satisfy regular expression "
        f"pattern: {_TARGET_PATTERN}"
    ), f"a policy ARN as targetArn gave message {message!r}"

    stray = _deployments_for(ggv2, policy_arn)
    assert stray == [], f"the refused request left {len(stray)} deployment(s) on the policy ARN"
    assert iot.get_policy(policyName=policy_name)["policyArn"] == policy_arn, (
        "the policy named as a target no longer reads back"
    )

    created = ggv2.create_deployment(
        targetArn=group_arn, deploymentName=deployment_name, tags=_TAG)
    deployment_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda: _retire(ggv2, iot, deployment_id, job_id))

    job = iot.describe_job(jobId=job_id)["job"]
    assert job["targets"] == [group_arn], f"the IoT job targets {job['targets']!r}, not the group"
    assert job["targetSelection"] == "CONTINUOUS", (
        f"a deployment's IoT job has targetSelection {job['targetSelection']!r}, expected CONTINUOUS"
    )
    assert job["jobArn"] == created["iotJobArn"], "DescribeJob's jobArn differs from the deployment's"
    mine = _deployments_for(ggv2, group_arn)
    assert [d["deploymentId"] for d in mine] == [deployment_id], (
        f"ListDeployments for the group lists {len(mine)} deployment(s), expected only the new one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
