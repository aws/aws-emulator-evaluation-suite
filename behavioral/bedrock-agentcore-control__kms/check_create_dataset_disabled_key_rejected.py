"""create-dataset-disabled-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-disabled-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_EXAMPLES = {"inlineExamples": {"examples": [
    {"scenario_id": "kms-01", "turns": [{"input": "What colour is a clear sky?"}]},
]}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _dataset_key_policy(account: str, region: str) -> str:
    """The account administers the key; the service principal may use it for this account's
    datasets, writes scoped by source account and dataset ARN."""
    dataset_arns = f"arn:aws:bedrock-agentcore:{region}:{account}:dataset/*"
    service = {"Service": "bedrock-agentcore.amazonaws.com"}
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "Admin", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "DatasetWrite", "Effect": "Allow", "Principal": service,
         "Action": "kms:GenerateDataKey", "Resource": "*",
         "Condition": {
             "StringEquals": {"aws:SourceAccount": account},
             "ArnLike": {"aws:SourceArn": dataset_arns},
             "StringLike": {
                 "kms:EncryptionContext:aws:bedrock-agentcore:datasetArn": dataset_arns},
         }},
        {"Sid": "DatasetRead", "Effect": "Allow", "Principal": service,
         "Action": ["kms:Decrypt", "kms:DescribeKey"], "Resource": "*"},
    ]})


def _drop_dataset(acc, dataset_id: str, *, budget_s: float = 180.0) -> None:
    """DeleteDataset, then read until not-found, so the key outlives the dataset."""
    acc.delete_dataset(datasetId=dataset_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            acc.get_dataset(datasetId=dataset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still readable {budget_s}s after delete")
        time.sleep(2)


def _names(acc) -> set:
    names, token = set(), None
    while True:
        page = acc.list_datasets(**({"nextToken": token} if token else {}))
        names.update(d["datasetName"] for d in page["datasets"])
        token = page.get("nextToken")
        if not token:
            return names


def _key_state(kms, key_id: str, want: str, *, budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"key still {state} rather than {want} after {budget_s}s")
        time.sleep(2)


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDataset naming a disabled customer managed key is refused at the call with a
    ValidationException and creates nothing; the same call succeeds once the key is enabled.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/datasets-encryption.html
    """
    kms = ctx.client("kms")
    acc = ctx.client("bedrock-agentcore-control")
    dataset_name = ctx.unique_name("dsk_").replace("-", "_")[:48]

    key = kms.create_key(
        Description="dataset encryption key",
        Policy=_dataset_key_policy(ctx.account, ctx.region),
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn, key_id = key["Arn"], key["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))

    kms.disable_key(KeyId=key_id)
    _key_state(kms, key_id, "Disabled")

    def create():
        return acc.create_dataset(
            datasetName=dataset_name,
            schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
            kmsKeyArn=key_arn,
            source=_EXAMPLES,
            tags={"check": CHECK},
        )

    try:
        accepted = create()
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        bad_id = accepted["datasetId"]
        ctx.on_cleanup(_teardown(lambda: _drop_dataset(acc, bad_id),
                                 "ResourceNotFoundException"))
        raise AssertionError(
            f"CreateDataset with a disabled key was accepted: status {accepted['status']!r}"
        )
    assert refusal == ("ValidationException", "The specified KMS key is in an invalid state"), (
        f"CreateDataset with a disabled key was refused with {refusal!r}"
    )
    assert dataset_name not in _names(acc), "the refused CreateDataset left a dataset behind"

    kms.enable_key(KeyId=key_id)
    _key_state(kms, key_id, "Enabled")
    made = create()
    dataset_id = made["datasetId"]
    ctx.on_cleanup(_teardown(lambda: _drop_dataset(acc, dataset_id),
                             "ResourceNotFoundException"))

    deadline = time.monotonic() + 180
    while True:
        got = acc.get_dataset(datasetId=dataset_id)
        if got["status"] != "CREATING":
            break
        assert time.monotonic() < deadline, "dataset still CREATING after 180s"
        time.sleep(2)
    assert got["status"] == "ACTIVE", (
        f"dataset under the enabled key settled in {got['status']!r}: {got.get('failureReason')!r}"
    )
    assert got.get("kmsKeyArn") == key_arn, (
        f"dataset reports kmsKeyArn {got.get('kmsKeyArn')!r}, not the key it was created with"
    )
    assert got["exampleCount"] == 1, f"dataset holds {got['exampleCount']!r} examples, not 1"
    assert got["datasetName"] == dataset_name, f"dataset name read back {got['datasetName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
