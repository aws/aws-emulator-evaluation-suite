"""create-dataset-disabled-kms-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-disabled-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_SCENARIO = {"scenario_id": "refund-window-01", "turns": [{"input": "How long do I have to return shoes?"}]}


def _key_policy(account: str) -> str:
    """The account administers the key; the AgentCore principal writes for this account only."""
    principal = {"Service": "bedrock-agentcore.amazonaws.com"}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "DatasetWrites",
                "Effect": "Allow",
                "Principal": principal,
                "Action": "kms:GenerateDataKey",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            },
            {
                "Sid": "DatasetReads",
                "Effect": "Allow",
                "Principal": principal,
                "Action": ["kms:Decrypt", "kms:DescribeKey"],
                "Resource": "*",
            },
        ],
    })


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_key(kms, key_arn: str, want: str) -> None:
    deadline = time.monotonic() + 60
    while True:
        state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"key is {state!r} after 60 s, expected {want!r}")
        time.sleep(1)


def _remove_dataset(bac, dataset_id: str) -> None:
    """Delete the dataset and wait until GetDataset reports it gone."""
    try:
        bac.delete_dataset(datasetId=dataset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 180
    while True:
        try:
            bac.get_dataset(datasetId=dataset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset {dataset_id!r} still readable 180 s after delete")
        time.sleep(2)


def _create_dataset(ctx, bac, name: str, key_arn: str) -> str:
    made = bac.create_dataset(
        datasetName=name,
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        source={"inlineExamples": {"examples": [_SCENARIO]}},
        kmsKeyArn=key_arn,
        tags={"purpose": CHECK},
    )
    dataset_id = made["datasetId"]
    ctx.on_cleanup(lambda d=dataset_id: _remove_dataset(bac, d))
    return dataset_id


def _await_active(bac, dataset_id: str) -> dict:
    """Poll until the dataset is ACTIVE; a failed create is asserted with its failureReason."""
    deadline = time.monotonic() + 180
    while True:
        got = bac.get_dataset(datasetId=dataset_id)
        if got["status"] == "ACTIVE":
            return got
        assert got["status"] != "CREATE_FAILED", f"dataset create failed: {got.get('failureReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still {got['status']!r} after 180 s, expected ACTIVE")
        time.sleep(2)


def _dataset_names(bac) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"maxResults": 100}
    while True:
        page = bac.list_datasets(**kwargs)
        names.update(d["datasetName"] for d in page["datasets"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]


def _new_key(ctx, kms) -> str:
    """A symmetric key with the dataset policy whose scheduled deletion runs after every dataset."""
    key = kms.create_key(
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Description=CHECK,
        Policy=_key_policy(ctx.account),
        Tags=[{"TagKey": "purpose", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return key["Arn"]


def _dataset_name(ctx, stem: str) -> str:
    raw = ctx.unique_name(stem).replace("-", "_")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:48]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDataset stores and reads back its examples under an enabled customer managed key, but
    refuses the identical request naming a disabled key, and no dataset of that name exists.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/datasets-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")

    enabled_arn = _new_key(ctx, kms)
    disabled_arn = _new_key(ctx, kms)
    kms.disable_key(KeyId=disabled_arn)
    _await_key(kms, disabled_arn, "Disabled")

    control_name = _dataset_name(ctx, "kmsok")
    dataset_id = _create_dataset(ctx, bac, control_name, enabled_arn)
    ready = _await_active(bac, dataset_id)
    assert ready.get("kmsKeyArn") == enabled_arn, f"GetDataset kmsKeyArn is {ready.get('kmsKeyArn')!r}"
    examples = bac.list_dataset_examples(datasetId=dataset_id, datasetVersion="DRAFT")["examples"]
    assert len(examples) == 1, f"ListDatasetExamples returned {len(examples)} examples: {examples!r}"
    stored = examples[0]
    assert stored.get("scenario_id") == _SCENARIO["scenario_id"], f"stored example is {stored!r}"
    assert stored.get("turns") == _SCENARIO["turns"], f"stored turns are {stored.get('turns')!r}"

    refused_name = _dataset_name(ctx, "kmsoff")
    try:
        accepted = _create_dataset(ctx, bac, refused_name, disabled_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"CreateDataset accepted a disabled key and made {accepted!r}")
    assert got == ("ValidationException", "The specified KMS key is in an invalid state"), (
        f"disabled key refusal was {got!r}"
    )
    listed = _dataset_names(bac)
    assert control_name in listed, f"ListDatasets omits the control dataset {control_name!r}"
    assert refused_name not in listed, f"ListDatasets shows refused dataset {refused_name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
