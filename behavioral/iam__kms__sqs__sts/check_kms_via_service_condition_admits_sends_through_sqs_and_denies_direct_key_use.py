"""kms-via-service-condition-admits-sends-through-sqs-and-denies-direct-key-use."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kms-via-service-condition-admits-sends-through-sqs-and-denies-direct-key-use"
GROUP = "overly-permissive"
SERVICES = ["iam", "kms", "sqs", "sts"]

_SESSION = "sim2real-via-service"
_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_KMS_DENIAL = re.compile(
    r"User: \S+ is not authorized to perform: (?P<action>kms:[A-Za-z]+) on resource: (?P<resource>\S+)(?: .*)?",
    re.DOTALL,
)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SQS uses a queue's customer key on the sender's behalf as the SQS service: a key grant limited by
    kms:ViaService to SQS lets a role send, but not call KMS itself, while a twin limited to SNS is
    refused the send with the KMS denial and enqueues nothing.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-key-management.html
    """
    sqs = ctx.client("sqs")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-viasvc-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, once the queue is gone.
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-viasvc-"),
        Attributes={"KmsMasterKeyId": key_arn, "KmsDataKeyReusePeriodSeconds": "60"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: _delete_queue_and_wait(sqs, url), *_GONE_QUEUE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    through_sqs = _make_role(ctx, iam, "sim2real-xsvc-viasqs-", queue_arn, key_arn, f"sqs.{ctx.region}.amazonaws.com")
    through_sns = _make_role(ctx, iam, "sim2real-xsvc-viasns-", queue_arn, key_arn, f"sns.{ctx.region}.amazonaws.com")
    sqs_side = _session_creds(ctx, through_sqs)
    sns_side = _session_creds(ctx, through_sns)
    sqs_side_sqs = ctx.client("sqs", creds=sqs_side)
    sns_side_sqs = ctx.client("sqs", creds=sns_side)

    body = f"via-sqs-é中-{uuid.uuid4()}"
    started = time.monotonic()
    _until_sent(lambda: sqs_side_sqs.send_message(QueueUrl=url, MessageBody=body))
    got = _drain(sqs, url, 1)
    latency = time.monotonic() - started
    assert got == [body], f"the SQS-limited key grant delivered {got!r}, expected [{body!r}]"

    direct = _denial(*_refusal(
        lambda: ctx.client("kms", creds=sqs_side).generate_data_key(KeyId=key_arn, KeySpec="AES_256")))
    expected = ("AccessDeniedException", "kms:GenerateDataKey", key_arn)
    assert direct == expected, f"a direct GenerateDataKey under the SQS-limited grant gave {direct!r}, expected {expected!r}"

    relayed = _denial(*_kms_refusal(lambda: sns_side_sqs.send_message(QueueUrl=url, MessageBody="via-sns")))
    expected = ("KMS.AccessDeniedException", "kms:GenerateDataKey", key_arn)
    assert relayed == expected, f"the SNS-limited grant's send gave {relayed!r}, expected {expected!r}"

    window = max(10.0, 3 * latency)
    held = _drain(sqs, url, 1, budget_s=window)
    assert held == [], f"the refused send must enqueue nothing; over {window:.0f}s the queue held {held!r}"


def _make_role(ctx, iam, prefix, queue_arn, key_arn, via):
    """A role this account may assume: SendMessage on the queue, and the key only through ``via``."""
    role = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": key_arn,
             "Condition": {"StringEquals": {"kms:ViaService": via}}},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="producer", PolicyDocument=json.dumps(doc))
    return f"arn:aws:iam::{ctx.account}:role/{role}"


def _remove_role(iam, role):
    for policy_name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy_name)
    iam.delete_role(RoleName=role)


def _delete_queue_and_wait(sqs, url):
    """Delete the queue, then poll until it no longer resolves, so the key outlives it."""
    sqs.delete_queue(QueueUrl=url)
    for attempt in range(10):
        try:
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE_QUEUE:
                return
            raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"queue still resolves after its delete: {url!r}")


def _session_creds(ctx, role_arn):
    """Credentials of a fresh session on ``role_arn``; a new trust policy is retried while it propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("AssumeRole never succeeded")


def _until_sent(call):
    """``call()`` retried while a new role's grants are still propagating to SQS or KMS."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "KMS.AccessDeniedException") or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the send never became allowed")


def _kms_refusal(call):
    """The refusal ``call()`` raises once its SendMessage grant has propagated."""
    for attempt in range(10):
        code, message = _refusal(call)
        if code != "AccessDenied":
            break
        time.sleep(min(2 ** attempt, 15))
    return code, message


def _denial(code, message):
    """``(code, action, resource)`` named by a KMS authorization refusal; any other message fails."""
    found = _KMS_DENIAL.fullmatch(message or "")
    assert found, f"the refusal {(code, message)!r} does not name a denied KMS action and resource"
    return code, found["action"], found["resource"]


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success fails with what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _drain(sqs, url, want, budget_s=40.0):
    """Bodies received (and deleted) from ``url`` until ``want`` arrive or the budget ends."""
    bodies = []
    deadline = time.monotonic() + budget_s
    while len(bodies) < want and time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for m in resp.get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
