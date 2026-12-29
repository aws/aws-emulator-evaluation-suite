"""fifo-topic-arn-suffix-is-part-of-the-encryption-context-a-key-policy-matches."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-arn-suffix-is-part-of-the-encryption-context-a-key-policy-matches"
GROUP = "encryption"
SERVICES = ["kms", "sns"]

_SEQUENCE = re.compile(r"[0-9]{20}")
_OPAQUE = re.compile(r"[0-9A-Za-z-]+")


def _schedule_key_removal(kms, key_id: str) -> None:
    """Deletion is scheduled once; a repeat counts as done only when the key reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _drop_topic(sns, arn: str) -> None:
    try:
        sns.delete_topic(TopicArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFound":
            raise


def _opaque_ids_around(middle: str, inner: tuple[str, ...]) -> bool:
    """``middle`` holds each ``inner`` literal in order, every gap one opaque per-request id the
    run cannot read back."""
    for literal in inner:
        gap, hit, middle = middle.partition(literal)
        if not hit or not _OPAQUE.fullmatch(gap):
            return False
    return bool(_OPAQUE.fullmatch(middle))


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO topic's ARN keeps its .fifo suffix in the aws:sns:topicArn encryption context: a key
    policy naming the suffixed ARN lets the FIFO topic publish and refuses the unsuffixed one.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-enable-encryption-for-topic.html
    """
    kms = ctx.client("kms")
    sns = ctx.client("sns")
    principal = ctx.client("sts").get_caller_identity()["Arn"]

    base = ctx.unique_name("sim2real-xsvc-fifoctx-")
    fifo_name = f"{base}.fifo"
    fifo_arn_expected = f"arn:aws:sns:{ctx.region}:{ctx.account}:{fifo_name}"
    root = f"arn:aws:iam::{ctx.account}:root"
    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "RootManagesKey", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "EncryptOnlyForTheFifoTopic", "Effect": "Deny", "Principal": {"AWS": root},
             "Action": ["kms:GenerateDataKey*", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringNotEquals": {
                 "kms:EncryptionContext:aws:sns:topicArn": fifo_arn_expected}}},
        ],
    }
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-fifoctx-key-"),
        Policy=json.dumps(key_policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _schedule_key_removal(kms, kid))
    key_id = key.get("KeyId") or ""
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey: expected a UUID KeyId, got {key_id!r}"
    )
    key_arn_pattern = (
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/{re.escape(key_id)}"
    )
    assert re.fullmatch(key_arn_pattern, key.get("Arn") or ""), (
        f"CreateKey: expected an Arn of key/<KeyId> in {ctx.region} and this account, "
        f"got {key.get('Arn')!r}"
    )

    labels = [{"Key": "sim2real", "Value": CHECK}]
    fifo_arn = sns.create_topic(
        Name=fifo_name,
        Attributes={"FifoTopic": "true", "KmsMasterKeyId": key["Arn"]},
        Tags=labels,
    )["TopicArn"]
    ctx.on_cleanup(lambda a=fifo_arn: _drop_topic(sns, a))
    plain_arn = sns.create_topic(
        Name=base, Attributes={"KmsMasterKeyId": key["Arn"]}, Tags=labels
    )["TopicArn"]
    ctx.on_cleanup(lambda a=plain_arn: _drop_topic(sns, a))

    assert fifo_arn == fifo_arn_expected, (
        f"CreateTopic with FifoTopic=true returned {fifo_arn!r}, expected {fifo_arn_expected!r}"
    )
    plain_arn_expected = f"arn:aws:sns:{ctx.region}:{ctx.account}:{base}"
    assert plain_arn == plain_arn_expected, (
        f"CreateTopic without FifoTopic returned {plain_arn!r}, expected {plain_arn_expected!r}"
    )
    fifo_attrs = sns.get_topic_attributes(TopicArn=fifo_arn)["Attributes"]
    fifo_flag, fifo_key = fifo_attrs.get("FifoTopic"), fifo_attrs.get("KmsMasterKeyId")
    assert (fifo_flag, fifo_key) == ("true", key["Arn"]), (
        f"FIFO topic attributes: expected FifoTopic 'true' under {key['Arn']!r}, got "
        f"FifoTopic={fifo_flag!r} and key {fifo_key!r}"
    )

    first = sns.publish(
        TopicArn=fifo_arn, Message="fifo-before-refusal", MessageGroupId="g1",
        MessageDeduplicationId="d0",
    )
    assert _SEQUENCE.fullmatch(first.get("SequenceNumber") or ""), (
        f"Publish on the .fifo topic before the unsuffixed one: expected a 20-digit "
        f"SequenceNumber, got {first!r}"
    )

    # Publish on the unsuffixed topic is retried only until SSE on the new topic takes effect.
    refused: tuple[str, str] = ("", "")
    for attempt in range(10):
        try:
            sns.publish(TopicArn=plain_arn, Message=f"unsuffixed-{attempt}")
        except ClientError as exc:
            err = exc.response["Error"]
            refused = (err.get("Code", ""), err.get("Message", ""))
            break
        if (ctx.time_left() or 900.0) < 60:
            break
        time.sleep(min(2 ** attempt, 8))
    start = (
        f"User: {principal} is not authorized to perform: kms:GenerateDataKey on resource: "
        f"{key['Arn']} with an explicit deny in a resource-based policy. Go to "
        f"https://{ctx.region}.console.aws.amazon.com/iam/home?region={ctx.region}"
        "#/authorization-details/"
    )
    inner = (
        " for complete details, or call the GetRequestAuthorizationDetails API with the "
        "following authorization id: ",
        " (Service: AWSKMS; Status Code: 400; Error Code: AccessDeniedException; Request ID: ",
    )
    end = "; Proxy: null)"
    text = refused[1]
    assert (refused[0] == "KMSAccessDenied" and text.startswith(start) and text.endswith(end)
            and _opaque_ids_around(text[len(start):len(text) - len(end)], inner)), (
        f"Publish on the topic named without .fifo: expected KMSAccessDenied with a message "
        f"starting {start!r} and ending {end!r}, got {refused!r}"
    )

    out = sns.publish(
        TopicArn=fifo_arn, Message="fifo-under-bound-key", MessageGroupId="g1",
        MessageDeduplicationId="d1",
    )
    assert _SEQUENCE.fullmatch(out.get("SequenceNumber") or ""), (
        f"Publish on the .fifo topic the key policy names: expected a 20-digit SequenceNumber, "
        f"got {out!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
