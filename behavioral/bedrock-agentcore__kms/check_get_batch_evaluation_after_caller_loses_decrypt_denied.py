"""get-batch-evaluation-after-caller-loses-decrypt-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-batch-evaluation-after-caller-loses-decrypt-denied"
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


def _key_policy(account: str, region: str, *, deny_decrypt: bool) -> str:
    """Account administers the key, the AgentCore principal encrypts for its batches; optionally
    every principal of the account is denied Decrypt."""
    batches = f"arn:aws:bedrock-agentcore:{region}:{account}:batch-evaluate/*"
    statements = [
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
    ]
    if deny_decrypt:
        statements.append({
            "Sid": "NoCallerDecrypt", "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "kms:Decrypt", "Resource": "*",
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


_SETTLED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}


def _settle(ace, batch_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = ace.get_batch_evaluation(batchEvaluationId=batch_id)
        if got["status"] in _SETTLED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"batch never settled in {budget_s:.0f} s; last status {got['status']!r}")
        time.sleep(2)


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


def _names(ace) -> set[str]:
    seen, token = set(), None
    while True:
        page = ace.list_batch_evaluations(**({"nextToken": token} if token else {}))
        seen.update(row["batchEvaluationName"] for row in page["batchEvaluations"])
        token = page.get("nextToken")
        if not token:
            return seen


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetBatchEvaluation of a batch under a customer key is refused once the key policy denies the
    caller Decrypt, while the batch still lists; lifting the deny makes the same read succeed again.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-encryption.html
    """
    ace = ctx.client("bedrock-agentcore")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    key = kms.create_key(
        Description="sim2real batch evaluation key",
        KeyUsage="ENCRYPT_DECRYPT", KeySpec="SYMMETRIC_DEFAULT",
        Policy=_key_policy(ctx.account, ctx.region, deny_decrypt=False),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _retire_key(kms, kid))

    group = ctx.unique_name("/sim2real-xsvc/agentcore-eval-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))

    name = "s2r_" + ctx.unique_name("get").replace("-", "_")[:40]
    started = ace.start_batch_evaluation(
        batchEvaluationName=name,
        evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
        dataSourceConfig={"cloudWatchLogs": {"serviceNames": ["sim2real-agent"], "logGroupNames": [group]}},
        kmsKeyArn=key["Arn"],
        tags={"sim2real": CHECK},
    )
    batch_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda bid=batch_id: _remove_batch(ace, bid))
    # The batch settles before the key policy changes, so no work of its own runs under the deny.
    before = _settle(ace, batch_id, 240)
    assert (before["status"], before.get("kmsKeyArn")) == ("COMPLETED", key["Arn"]), (
        f"the control read gave status {before['status']!r} and kmsKeyArn {before.get('kmsKeyArn')!r}"
    )

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                       Policy=_key_policy(ctx.account, ctx.region, deny_decrypt=True))
    def graded(exc: ClientError) -> tuple[str, bool, bool]:
        """Code, whether the message states the caller lacks key permission, and whether it names the key."""
        msg = exc.response["Error"]["Message"]
        return (exc.response["Error"]["Code"],
                "does not have permission to use the KMS key" in msg, key["KeyId"] in msg)

    expected = ("AccessDeniedException", True, True)
    # KMS applies a key policy change within seconds; the read is repeated until the deny bites.
    for attempt in range(10):
        try:
            ace.get_batch_evaluation(batchEvaluationId=batch_id)
        except ClientError as exc:
            got = graded(exc)
            break
        time.sleep(min(2 ** attempt, 8))
    else:
        raise AssertionError("GetBatchEvaluation kept answering after the key policy denied Decrypt")
    assert got == expected, (
        f"the denied read answered (code, permission wording, names key) {got!r}, expected {expected!r}"
    )
    assert name in _names(ace), "ListBatchEvaluations dropped the batch while its key denies Decrypt"

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                       Policy=_key_policy(ctx.account, ctx.region, deny_decrypt=False))
    for attempt in range(10):
        try:
            after = ace.get_batch_evaluation(batchEvaluationId=batch_id)
            break
        except ClientError as exc:
            if graded(exc) != expected or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    assert (after["batchEvaluationId"], after["status"], after.get("kmsKeyArn")) == (
        batch_id, "COMPLETED", key["Arn"]
    ), f"the read after the deny was lifted gave {after['status']!r} with key {after.get('kmsKeyArn')!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
