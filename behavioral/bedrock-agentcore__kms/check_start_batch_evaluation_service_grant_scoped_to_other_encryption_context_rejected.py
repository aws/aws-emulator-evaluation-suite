"""start-batch-evaluation-service-grant-scoped-to-other-encryption-context-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-service-grant-scoped-to-other-encryption-context-rejected"
GROUP = "kms-key-policy"
SERVICES = ["bedrock-agentcore", "kms"]

_SERVICE_PRINCIPAL = "bedrock-agentcore.amazonaws.com"
_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "STOPPED", "FAILED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it was accepted: {result!r}")


def _batch_name(ctx) -> str:
    raw = ctx.unique_name("sim2realenccontext")
    return "".join(c for c in raw if c.isalnum() or c == "_")[:48]


def _account_admin(ctx) -> dict:
    return {
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }


def _service_grant(ctx, context_arns: str) -> dict:
    batch_arns = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:batch-evaluate/*"
    return {
        "Sid": "AgentCoreWritesBatchOutput",
        "Effect": "Allow",
        "Principal": {"Service": _SERVICE_PRINCIPAL},
        "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
        "Resource": "*",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": ctx.account},
            "ArnLike": {"aws:SourceArn": batch_arns},
            "StringLike": {"kms:EncryptionContext:aws:bedrock-agentcore:batchEvaluationArn": context_arns},
        },
    }


def _schedule_key_deletion(kms, key_id: str) -> None:
    _teardown(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7),
              "NotFoundException")()


def _own_batch_names(agentcore, name: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"maxResults": 100, **({"nextToken": token} if token else {})}
        page = agentcore.list_batch_evaluations(**kwargs)
        found += [b for b in page["batchEvaluations"] if b["batchEvaluationName"] == name]
        token = page.get("nextToken")
        if not token:
            return found


def _start_after_policy_change(start, *, attempts: int = 10):
    """Start the batch once a key policy change is visible to the service (bounded backoff)."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return start()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _delete_batch(agentcore, batch_id: str) -> None:
    """Stop the batch, wait until it is terminal, delete it and wait until it is gone."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=batch_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ConflictException", "ResourceNotFoundException"):
            raise
    deadline = time.monotonic() + 240
    while True:
        try:
            status = agentcore.get_batch_evaluation(batchEvaluationId=batch_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"batch evaluation still {status!r} after 240 s")
        time.sleep(2)
    _teardown(lambda: agentcore.delete_batch_evaluation(batchEvaluationId=batch_id),
              "ResourceNotFoundException")()
    while time.monotonic() < deadline:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=batch_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("batch evaluation still readable 240 s after its delete")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBatchEvaluation refuses a key whose service principal grant requires a batchEvaluationArn
    encryption context naming evaluator ARNs, and accepts the request once it names batch evaluations.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-encryption.html
    """
    kms = ctx.client("kms")
    evaluator_arns = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:evaluator/*"
    batch_arns = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:batch-evaluate/*"
    logs = ctx.client("logs")
    agentcore = ctx.client("bedrock-agentcore")

    key = kms.create_key(
        Description="sim2real batch evaluation output key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=json.dumps({"Version": "2012-10-17",
                           "Statement": [_account_admin(ctx), _service_grant(ctx, evaluator_arns)]}),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _schedule_key_deletion(kms, kid))

    log_group = ctx.unique_name("/sim2real/agentcore-enc-context")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))

    name = _batch_name(ctx)

    def start():
        return agentcore.start_batch_evaluation(
            batchEvaluationName=name,
            kmsKeyArn=key_arn,
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            dataSourceConfig={"cloudWatchLogs": {
                "logGroupNames": [log_group], "serviceNames": ["sim2real-enc-context"]}},
            tags={"sim2real": CHECK},
        )

    expected = ("ValidationException",
                "The KMS key <key-arn> key policy does not grant the service permission to encrypt."
                " Add kms:GenerateDataKey permission for the service role.")
    code, message = _refusal(start)
    # The message names the check's own key; it is placed by shape.
    got = (code, message.replace(key_arn, "<key-arn>"))
    assert got == expected, f"a service grant whose encryption context names evaluators gave {got!r}, expected {expected!r}"
    leaked = _own_batch_names(agentcore, name)
    assert leaked == [], f"the refused start still created batch evaluation(s): {leaked!r}"

    kms.put_key_policy(
        KeyId=key_arn,
        PolicyName="default",
        Policy=json.dumps({"Version": "2012-10-17",
                           "Statement": [_account_admin(ctx), _service_grant(ctx, batch_arns)]}),
    )
    started = _start_after_policy_change(start)
    batch_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda bid=batch_id: _delete_batch(agentcore, bid))
    assert started["kmsKeyArn"] == key_arn, (
        f"StartBatchEvaluation echoed kmsKeyArn {started.get('kmsKeyArn')!r}, expected the check's key"
    )

    read = agentcore.get_batch_evaluation(batchEvaluationId=batch_id)
    assert read["kmsKeyArn"] == key_arn, (
        f"GetBatchEvaluation reports kmsKeyArn {read.get('kmsKeyArn')!r}, expected the check's key"
    )
    listed = _own_batch_names(agentcore, name)
    assert [b["batchEvaluationId"] for b in listed] == [batch_id], (
        f"ListBatchEvaluations shows {len(listed)} batch evaluation(s) named for this check, expected 1"
    )
    assert listed[0].get("kmsKeyArn") == key_arn, (
        f"ListBatchEvaluations reports kmsKeyArn {listed[0].get('kmsKeyArn')!r}, expected the check's key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
