"""create-queue-policy-over-fifty-principals-creates-nothing-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-policy-over-fifty-principals-creates-nothing-rejected"
GROUP = "policy-limits"
SERVICES = ["sqs", "iam"]

_UNRESOLVED = "Invalid value for the parameter Policy."
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(fn):
    """``fn()``'s result, or its ClientError as ``(code, message)``."""
    try:
        return fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _create(ctx, sqs, name: str, policy: dict):
    """CreateQueue with ``policy``, re-sent while SQS cannot yet resolve the new role (IAM lag)."""
    delay = 1.0
    got = None
    for _ in range(8):
        got = _outcome(lambda: sqs.create_queue(
            QueueName=name, Attributes={"Policy": json.dumps(policy)},
            tags={"sim2real": CHECK}))
        if got != ("InvalidAttributeValue", _UNRESOLVED):
            return got
        left = ctx.time_left()
        if left is not None and left < delay + 30:
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"SQS kept refusing the new role's sessions as principals: {got!r}")


def _statement_policy(queue_arn: str, principals: list[str]) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnSessionsMaySend", "Effect": "Allow",
            "Principal": {"AWS": principals},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
        }],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQueue refuses a Policy statement naming 51 distinct principals and creates no queue;
    the same statement with 50 principals creates the queue and stores all 50.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/quotas-policies.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-sqsprin-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-behav-prinq-")
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}"
    sessions = [f"arn:aws:sts::{ctx.account}:assumed-role/{role}/sender-{i:02d}" for i in range(51)]

    refused = _create(ctx, sqs, name, _statement_policy(queue_arn, sessions))
    if isinstance(refused, dict) and "QueueUrl" in refused:
        ctx.on_cleanup(_teardown(lambda u=refused["QueueUrl"]: sqs.delete_queue(QueueUrl=u), _GONE))
    assert refused == (
        "InvalidAttributeValue",
        "Invalid value for the parameter 51 principals were found in a statement from the "
        "submitted policy, max allowed is 50.",
    ), f"CreateQueue with 51 principals in one statement answered {refused!r}"

    lookup = _outcome(lambda: sqs.get_queue_url(QueueName=name))
    assert lookup == (_GONE, "The specified queue does not exist."), (
        f"after the refused CreateQueue, GetQueueUrl for its name answered {lookup!r}")

    created = _create(ctx, sqs, name, _statement_policy(queue_arn, sessions[:50]))
    assert isinstance(created, dict) and "QueueUrl" in created, (
        f"CreateQueue with 50 principals in one statement answered {created!r}")
    url = created["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy", "QueueArn"])["Attributes"]
    assert attrs.get("QueueArn") == queue_arn, f"the created queue reports ARN {attrs.get('QueueArn')!r}"
    stored = json.loads(attrs.get("Policy") or "{}").get("Statement", [])
    principals = stored[0].get("Principal", {}).get("AWS") if len(stored) == 1 else None
    assert isinstance(principals, list) and sorted(principals) == sorted(sessions[:50]), (
        f"the stored statement names {len(principals or [])} principal(s), expected the 50 sent: "
        f"{stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
