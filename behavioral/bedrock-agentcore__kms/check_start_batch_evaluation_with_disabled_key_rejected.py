"""start-batch-evaluation-with-disabled-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-with-disabled-key-rejected"
GROUP = "kms-encryption"
SERVICES = ["bedrock-agentcore", "kms"]

_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")


def _job_name(ctx, stem: str) -> str:
    """A unique batch evaluation name in the letters, digits and underscores the API allows."""
    raw = ctx.unique_name(stem)
    kept = "".join(ch if ch.isalnum() else "_" for ch in raw)
    return kept[:48]


def _key_policy(account: str) -> str:
    root = f"arn:aws:iam::{account}:root"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "AgentCoreWrites", "Effect": "Allow",
             "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _await_key_state(kms, key_id: str, state: str) -> None:
    deadline = time.monotonic() + 60
    while True:
        got = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if got == state:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"key never reached {state!r}; last state {got!r}")
        time.sleep(2)


def _own_job_names(agentcore) -> set:
    names, token = set(), None
    while True:
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        names.update(item["batchEvaluationName"] for item in page.get("batchEvaluations", []))
        token = page.get("nextToken")
        if not token:
            return names


def _retire_job(agentcore, job_id: str) -> None:
    """Stop the job if it is still running, wait for a terminal state, delete it, wait until gone."""
    try:
        status = agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _TERMINAL:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    deadline = time.monotonic() + 120
    while agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError("batch evaluation never reached a terminal state")
        time.sleep(2)
    agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
    while True:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline + 60:
            raise AssertionError("deleted batch evaluation is still readable")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBatchEvaluation naming a disabled customer managed key fails validation and creates no
    job; once the key is enabled again the identical request starts a job bound to that key.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-encryption.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    log_group = ctx.unique_name("/agentcore-kms/kms-off")
    logs.create_log_group(logGroupName=log_group, tags={"scenario": CHECK})
    ctx.on_cleanup(lambda: _gone_ok(lambda: logs.delete_log_group(logGroupName=log_group)))

    key = kms.create_key(
        Description=f"customer managed key for {CHECK}", Policy=_key_policy(ctx.account),
        Tags=[{"TagKey": "scenario", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)))

    kms.disable_key(KeyId=key_arn)
    _await_key_state(kms, key_arn, "Disabled")

    name = _job_name(ctx, "agentcorekmsoff")
    request = {
        "batchEvaluationName": name,
        "kmsKeyArn": key_arn,
        "evaluators": [{"evaluatorId": "Builtin.Helpfulness"}],
        "dataSourceConfig": {"cloudWatchLogs": {
            "serviceNames": ["agent-kms-off"], "logGroupNames": [log_group]}},
        "tags": {"scenario": CHECK},
    }

    def _start_refused():
        started = agentcore.start_batch_evaluation(**request)
        ctx.on_cleanup(lambda jid=started["batchEvaluationId"]: _retire_job(agentcore, jid))
        return started

    code, message = _refusal(_start_refused)
    expected = (
        "ValidationException",
        f"The KMS key {key_arn} is not in an enabled state (current state: Disabled)",
    )
    assert (code, message) == expected, (
        f"a disabled key gave {(code, message)!r}"
    )
    assert name not in _own_job_names(agentcore), (
        f"the refused request still listed a batch evaluation named {name!r}"
    )

    kms.enable_key(KeyId=key_arn)
    _await_key_state(kms, key_arn, "Enabled")

    started = None
    for attempt in range(8):
        try:
            started = agentcore.start_batch_evaluation(**request)
            break
        except ClientError as exc:
            # A re-enabled key can take a few seconds to be usable by the service.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda: _retire_job(agentcore, job_id))

    got = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
    assert got["batchEvaluationName"] == name, f"job name read back {got['batchEvaluationName']!r}"
    assert got.get("kmsKeyArn") == key_arn, (
        f"the started job reports key {got.get('kmsKeyArn')!r}, expected the enabled key"
    )
    deadline = time.monotonic() + 60
    while name not in _own_job_names(agentcore):
        if time.monotonic() > deadline:
            raise AssertionError(f"the started batch evaluation {name!r} never listed")
        time.sleep(2)
    _retire_job(agentcore, job_id)


def _gone_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
