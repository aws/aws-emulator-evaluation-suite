"""publish-on-a-topic-under-an-asymmetric-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-on-a-topic-under-an-asymmetric-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "sns"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REQUEST_ID = re.compile(r"Request ID: [0-9a-fA-F-]+;")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SNS encrypts messages only under a symmetric encryption KMS key: publishing to a topic
    configured with an RSA key fails, and the same topic switched to a symmetric key publishes.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/symmetric-asymmetric.html
    """
    kms = ctx.client("kms")
    sns = ctx.client("sns")

    rsa_key = kms.create_key(
        KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT",
        Description=ctx.unique_name("sim2real-behav-snsasym-"),
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=rsa_key["KeyId"], PendingWindowInDays=7))

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-behav-snsasym-"),
        Attributes={"KmsMasterKeyId": rsa_key["Arn"]},
    )["TopicArn"]
    ctx.on_cleanup(lambda: _delete_topic(sns, topic))

    try:
        sns.publish(TopicArn=topic, Message="sim2real-behav-snsasym-payload")
        raise AssertionError("Publish on a topic encrypted under the RSA_2048 key unexpectedly succeeded")
    except ClientError as exc:
        err = exc.response.get("Error", {})
        want_message = (
            "You cannot generate a data key with an asymmetric CMK (Service: AWSKMS; "
            "Status Code: 400; Error Code: InvalidKeyUsageException; Request ID: <id>; Proxy: null)"
        )
        got_message = _REQUEST_ID.sub("Request ID: <id>;", err.get("Message") or "")
        assert (err.get("Code"), got_message) == ("ParameterValueInvalid", want_message), (
            f"Publish under the RSA_2048 key: expected ('ParameterValueInvalid', {want_message!r}), "
            f"got {(err.get('Code'), got_message)!r}"
        )

    # Positive control: the identical topic switched to a symmetric key publishes.
    sym_key = kms.create_key(
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Description=ctx.unique_name("sim2real-behav-snsasym-sym-"),
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=sym_key["KeyId"], PendingWindowInDays=7))
    sns.set_topic_attributes(TopicArn=topic, AttributeName="KmsMasterKeyId", AttributeValue=sym_key["Arn"])
    published = sns.publish(TopicArn=topic, Message="sim2real-behav-snsasym-control")
    assert re.fullmatch(_UUID, published.get("MessageId") or ""), (
        f"Publish under the symmetric key: expected a UUID MessageId, got {published!r}"
    )


def _delete_topic(sns, topic_arn: str, timeout_s: float = 60.0) -> None:
    """Delete the topic and poll GetTopicAttributes until it is gone, so the keys it named are
    safe to schedule for deletion once this returns."""
    sns.delete_topic(TopicArn=topic_arn)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            sns.get_topic_attributes(TopicArn=topic_arn)
        except sns.exceptions.NotFoundException:
            return
        time.sleep(2)
    raise AssertionError(f"topic still present {timeout_s}s after its delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
