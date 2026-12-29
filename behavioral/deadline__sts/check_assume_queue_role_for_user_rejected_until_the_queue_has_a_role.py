"""assume-queue-role-for-user-rejected-until-the-queue-has-a-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-queue-role-for-user-rejected-until-the-queue-has-a-role"
GROUP = "cross-service"
SERVICES = ["deadline", "sts"]

_TAG = {"sim2real": "deadline-roleless-queue"}
_NO_ROLE = ("ValidationException", "Required parameter Queue.queueRoleArn is not provided.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _code_and_message(call) -> tuple[str, str]:
    """(code, message) of a refused call; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("a queue with no role vended credentials")


def _drop_queue(dl, farm_id: str, queue_id: str) -> None:
    """DeleteQueue, then read GetQueue until it reports the queue missing."""
    dl.delete_queue(farmId=farm_id, queueId=queue_id)
    for _ in range(20):
        try:
            dl.get_queue(farmId=farm_id, queueId=queue_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("queue still readable 40 s after DeleteQueue")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A queue created without a role refuses AssumeQueueRoleForUser and ForRead with a
    ValidationException; once UpdateQueue gives it a role, the user call vends a session of it.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_AssumeQueueRoleForUser.html
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-qnr-farm-"),
                             tags=_TAG)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm farmId is {farm_id!r}"
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    farm_arn = f"arn:{partition}:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"

    queue_id = dl.create_queue(farmId=farm_id, tags=_TAG,
                               displayName=ctx.unique_name("sim2real-xsvc-qnr-q-"))["queueId"]
    # A queue writes its own log group, which outlives DeleteQueue; reap it after the queue.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(lambda: _drop_queue(dl, farm_id, queue_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), f"CreateQueue queueId is {queue_id!r}"

    user = _code_and_message(lambda: dl.assume_queue_role_for_user(farmId=farm_id,
                                                                   queueId=queue_id))
    assert user == _NO_ROLE, f"AssumeQueueRoleForUser on a roleless queue answered {user!r}"
    read = _code_and_message(lambda: dl.assume_queue_role_for_read(farmId=farm_id,
                                                                   queueId=queue_id))
    assert read == _NO_ROLE, f"AssumeQueueRoleForRead on a roleless queue answered {read!r}"
    queue = dl.get_queue(farmId=farm_id, queueId=queue_id)
    assert "roleArn" not in queue, f"roleless queue reads back roleArn {queue.get('roleArn')!r}"

    role = ctx.unique_name("sim2real-xsvc-qnr-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["credentials.deadline.amazonaws.com",
                                      "deadline.amazonaws.com"]},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                          "ArnEquals": {"aws:SourceArn": farm_arn}},
        }],
    })
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    want_role = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    assert role_arn == want_role, f"CreateRole Arn is {role_arn!r}, expected {want_role!r}"

    pause = 1.5
    for attempt in range(10):
        try:
            dl.update_queue(farmId=farm_id, queueId=queue_id, roleArn=role_arn)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The new role's trust is refused until IAM has propagated it.
            if err["Code"] != "ValidationException" or not err.get("Message", "").startswith(
                    "Could not sts:AssumeRole ") or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 15.0)

    want = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{queue_id}"
    seen = ""
    for _ in range(10):
        creds = dl.assume_queue_role_for_user(farmId=farm_id, queueId=queue_id)["credentials"]
        sts = ctx.client("sts", creds={"aws_access_key_id": creds["accessKeyId"],
                                       "aws_secret_access_key": creds["secretAccessKey"],
                                       "aws_session_token": creds["sessionToken"]})
        seen = sts.get_caller_identity()["Arn"]
        if seen == want:
            break
        time.sleep(2)
    assert seen == want, f"user credentials after UpdateQueue resolve to {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
