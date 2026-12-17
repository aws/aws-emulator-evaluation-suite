"""start-batch-evaluation-disabled-key-rejected-keyless-twin-accepted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-disabled-key-rejected-keyless-twin-accepted"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore", "kms"]


def _undo(fn, *gone: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _policy(account: str, region: str) -> str:
    """Key policy: the account administers the key; the AgentCore principal may encrypt for its batches."""
    batches = f"arn:aws:bedrock-agentcore:{region}:{account}:batch-evaluate/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "EvaluationsService", "Effect": "Allow",
             "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {
                 "StringEquals": {"aws:SourceAccount": account},
                 "ArnLike": {"aws:SourceArn": batches},
                 "StringLike": {"kms:EncryptionContext:aws:bedrock-agentcore:batchEvaluationArn": batches},
             }},
        ],
    })


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
            try:
                _key_state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            except Exception:
                raise exc
            if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                raise
        if exc.response["Error"]["Code"] not in ("NotFoundException", "KMSInvalidStateException"):
            raise


def _remove_batch(ace, batch_id: str) -> None:
    """Stop if running, delete once terminal, then wait until the batch reads as gone."""
    try:
        ace.stop_batch_evaluation(batchEvaluationId=batch_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ConflictException", "ResourceNotFoundException"):
            raise
    deadline = time.monotonic() + 40
    delay = 1.0
    while True:
        try:
            ace.delete_batch_evaluation(batchEvaluationId=batch_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    while time.monotonic() < deadline:
        try:
            ace.get_batch_evaluation(batchEvaluationId=batch_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"batch evaluation {batch_id} still readable 40 s after its delete")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _names(ace) -> set[str]:
    seen, token = set(), None
    while True:
        page = ace.list_batch_evaluations(**({"nextToken": token} if token else {}))
        seen.update(row["batchEvaluationName"] for row in page["batchEvaluations"])
        token = page.get("nextToken")
        if not token:
            return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBatchEvaluation refuses a disabled customer key, while the same request with no key is
    accepted and carries no kmsKeyArn; once the key is enabled again the keyed request is accepted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-encryption.html
    """
    ace = ctx.client("bedrock-agentcore")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    key = kms.create_key(
        Description="sim2real batch evaluation key",
        KeyUsage="ENCRYPT_DECRYPT", KeySpec="SYMMETRIC_DEFAULT",
        Policy=_policy(ctx.account, ctx.region),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _retire_key(kms, kid))

    group = ctx.unique_name("/sim2real-xsvc/agentcore-eval-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))

    def start(name: str, **key_arg):
        return ace.start_batch_evaluation(
            batchEvaluationName=name,
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            dataSourceConfig={"cloudWatchLogs": {"serviceNames": ["sim2real-agent"], "logGroupNames": [group]}},
            tags={"sim2real": CHECK},
            **key_arg,
        )

    # The key is disabled before any batch uses it, so nothing in flight depends on it.
    kms.disable_key(KeyId=key["KeyId"])
    assert kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"] == "Disabled", (
        "the key did not report Disabled after DisableKey"
    )
    stem = ctx.unique_name("off").replace("-", "_")[:36]
    refused = f"s2r_{stem}_a"
    def graded(code: str, msg: str) -> tuple[str, bool, bool, bool]:
        """Code, whether the message says the key is not enabled, names its Disabled state, and names the key."""
        return code, "is not in an enabled state" in msg, "Disabled" in msg, key["KeyId"] in msg

    got = graded(*_refusal(lambda: start(refused, kmsKeyArn=key["Arn"])))
    expected = ("ValidationException", True, True, True)
    assert got == expected, (
        f"a disabled key answered (code, not-enabled wording, Disabled state, names key) {got!r}, "
        f"expected {expected!r}"
    )

    plain = start(f"s2r_{stem}_b")
    ctx.on_cleanup(lambda bid=plain["batchEvaluationId"]: _remove_batch(ace, bid))
    plain_read = ace.get_batch_evaluation(batchEvaluationId=plain["batchEvaluationId"])
    assert "kmsKeyArn" not in plain_read, (
        f"a batch started without a key reports kmsKeyArn {plain_read.get('kmsKeyArn')!r}"
    )
    listed = _names(ace)
    assert plain["batchEvaluationName"] in listed, "the keyless batch is missing from ListBatchEvaluations"
    assert refused not in listed, f"the refused start still created batch evaluation {refused!r}"

    kms.enable_key(KeyId=key["KeyId"])
    # KMS reports a re-enabled key as usable within seconds; the start is retried while it is not.
    for attempt in range(10):
        try:
            keyed = start(f"s2r_{stem}_c{attempt}", kmsKeyArn=key["Arn"])
            break
        except ClientError as exc:
            if graded(exc.response["Error"]["Code"], exc.response["Error"]["Message"]) != expected or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda bid=keyed["batchEvaluationId"]: _remove_batch(ace, bid))
    keyed_read = ace.get_batch_evaluation(batchEvaluationId=keyed["batchEvaluationId"])
    assert keyed_read.get("kmsKeyArn") == key["Arn"], (
        f"the start admitted after EnableKey reads back kmsKeyArn {keyed_read.get('kmsKeyArn')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
