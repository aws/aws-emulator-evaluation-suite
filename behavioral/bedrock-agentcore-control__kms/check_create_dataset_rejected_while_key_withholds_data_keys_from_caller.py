"""create-dataset-rejected-while-key-withholds-data-keys-from-caller."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-rejected-while-key-withholds-data-keys-from-caller"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]
_DATASET_ID = r"[a-zA-Z0-9_-]{1,110}"

_EXAMPLE = {"scenario_id": "warranty-claim-07", "turns": [{"input": "Is a cracked screen covered?"}]}


def _policy(account: str, *, caller_blocked: bool) -> str:
    """The AgentCore principal may always use the key; ``caller_blocked`` denies the account data keys."""
    root = {"AWS": f"arn:aws:iam::{account}:root"}
    service = {"Service": "bedrock-agentcore.amazonaws.com"}
    statements = [
        {"Sid": "AccountOwns", "Effect": "Allow", "Principal": root, "Action": "kms:*", "Resource": "*"},
        {"Sid": "ServiceUses", "Effect": "Allow", "Principal": service,
         "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"], "Resource": "*",
         "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
    ]
    if caller_blocked:
        statements.append({"Sid": "NoCallerDataKeys", "Effect": "Deny", "Principal": root,
                           "Action": "kms:GenerateDataKey", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _retire(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _purge(ac, dataset_id: str) -> None:
    """DeleteDataset, then poll GetDataset until not-found so the key outlives the dataset."""
    try:
        ac.delete_dataset(datasetId=dataset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 180
    while True:
        try:
            ac.get_dataset(datasetId=dataset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the dataset still reads three minutes after DeleteDataset")
        time.sleep(2)


def _names(ac) -> set[str]:
    seen, token = set(), None
    while True:
        page = ac.list_datasets(**({"nextToken": token} if token else {}))
        seen.update(d["datasetName"] for d in page.get("datasets", []))
        token = page.get("nextToken")
        if not token:
            return seen


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDataset checks the caller's own KMS access before it accepts: a key that lets the service
    in but denies the caller GenerateDataKey is refused and no dataset is made; lifting the deny admits it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/datasets-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")
    name = "sim2real_xsvc_" + ctx.unique_name("")

    key = kms.create_key(
        Description="sim2real-xsvc dataset key", KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Policy=_policy(ctx.account, caller_blocked=True),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _retire(kms, kid))

    request = dict(datasetName=name, schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
                   source={"inlineExamples": {"examples": [_EXAMPLE]}}, kmsKeyArn=key["Arn"],
                   tags={"sim2real": CHECK})
    try:
        stray = ac.create_dataset(**request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda did=stray["datasetId"]: _purge(ac, did))
        raise AssertionError(f"CreateDataset accepted a key that denies the caller data keys: {stray['status']!r}")
    # the text after the key names the calling principal and request ids, never graded
    head = got[1].partition(" User: ")[0]
    assert (got[0], head) == (
        "AccessDeniedException", f"The caller does not have permission to use the KMS key: {key['Arn']}."
    ), f"the refused create answered {(got[0], head)!r}"
    assert name not in _names(ac), "ListDatasets lists the dataset whose create was refused"

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                       Policy=_policy(ctx.account, caller_blocked=False))
    made = None
    for attempt in range(10):
        try:
            made = ac.create_dataset(**request)
            break
        except ClientError as exc:
            # the lifted deny reaches KMS eventually; only the graded refusal is waited out
            again = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", "").partition(" User: ")[0])
            if again != (got[0], head) or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    dataset_id = made["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _purge(ac, did))
    assert re.fullmatch(_DATASET_ID, dataset_id), (
        f"CreateDataset returned a datasetId of {len(dataset_id)} characters off its documented pattern"
    )
    arn = re.fullmatch(
        rf"arn:aws[a-z-]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:dataset/({_DATASET_ID})",
        made["datasetArn"],
    )
    assert arn and arn.group(1) == dataset_id, (
        f"CreateDataset returned a datasetArn of {len(made['datasetArn'])} characters, well formed: {bool(arn)}, "
        f"ending in the datasetId: {bool(arn) and arn.group(1) == dataset_id}"
    )

    deadline = time.monotonic() + 240
    while True:
        ready = ac.get_dataset(datasetId=dataset_id)
        if ready["status"] not in ("CREATING", "UPDATING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the dataset was still {ready['status']!r} after four minutes")
        time.sleep(2)
    assert (ready["status"], ready.get("kmsKeyArn"), ready["datasetName"]) == ("ACTIVE", key["Arn"], name), (
        f"the admitted dataset settled {ready['status']!r}, key is ours: {ready.get('kmsKeyArn') == key['Arn']}, "
        f"name is ours: {ready['datasetName'] == name}"
    )
    stored = ac.list_dataset_examples(datasetId=dataset_id, datasetVersion="DRAFT")["examples"]
    assert [(e.get("scenario_id"), e.get("turns")) for e in stored] == [
        (_EXAMPLE["scenario_id"], _EXAMPLE["turns"])
    ], f"the encrypted dataset holds examples {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
