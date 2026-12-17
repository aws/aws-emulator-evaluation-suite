"""create-dataset-caller-without-generate-data-key-rejected-until-granted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-caller-without-generate-data-key-rejected-until-granted"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_EXAMPLE = {"scenario_id": "warranty-claim-07", "turns": [{"input": "Is a cracked screen covered?"}]}
_DATASET_ACTIONS = [
    "bedrock-agentcore:CreateDataset",
    "bedrock-agentcore:GetDataset",
    "bedrock-agentcore:ListDatasets",
    "bedrock-agentcore:TagResource",
]
_SESSION = "sim2real-dataset-kms"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_DATASET_ID = re.compile(r"[a-zA-Z0-9_-]{1,110}")


def _service_key_policy(account: str) -> str:
    """IAM in the account governs callers; the AgentCore principal may use the key for this account."""
    svc = {"Service": "bedrock-agentcore.amazonaws.com"}
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountIam", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "ServiceWrites", "Effect": "Allow", "Principal": svc, "Action": "kms:GenerateDataKey",
         "Resource": "*", "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        {"Sid": "ServiceReads", "Effect": "Allow", "Principal": svc,
         "Action": ["kms:Decrypt", "kms:DescribeKey"], "Resource": "*"},
    ]})


def _quiet_if_gone(undo, *codes: str):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _retire_key(kms, key_id: str) -> None:
    """Schedule deletion; a key already pending deletion is accepted only after reading it so."""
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


def _grant_doc(key_arn: str, kms_actions: list) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": _DATASET_ACTIONS, "Resource": "*"},
        {"Effect": "Allow", "Action": kms_actions, "Resource": key_arn},
    ]})


def _caller_client(ctx, role_arn: str) -> tuple:
    """A control-plane client signed as ``role_arn`` and the session ARN STS reports for it, retried
    while STS does not yet accept the role."""
    sts = ctx.client("sts")
    creds = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert creds is not None, "AssumeRole returned no credentials"
    signed = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    session_arn = ctx.client("sts", creds=signed).get_caller_identity()["Arn"]
    return ctx.client("bedrock-agentcore-control", creds=signed), session_arn


def _remove_dataset(bac, dataset_id: str) -> None:
    """Delete the dataset, then read until it is gone so the key outlives it."""
    _quiet_if_gone(lambda: bac.delete_dataset(datasetId=dataset_id), "ResourceNotFoundException")()
    stop = time.monotonic() + 180
    while True:
        try:
            bac.get_dataset(datasetId=dataset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("a dataset was still readable 180 s after its delete")
        time.sleep(2)


def _settle(bac, dataset_id: str) -> dict:
    stop = time.monotonic() + 240
    while True:
        got = bac.get_dataset(datasetId=dataset_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"the dataset stayed {got['status']!r} for 240 s")
        time.sleep(2)


def _datasets_named(bac, name: str) -> list:
    found, kwargs = [], {}
    while True:
        page = bac.list_datasets(**kwargs)
        found += [d["datasetId"] for d in page["datasets"] if d["datasetName"] == name]
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


def _code_and_head(exc: ClientError) -> tuple:
    message = exc.response["Error"].get("Message", "")
    return exc.response["Error"]["Code"], message.split(" (Service: ", 1)[0]


def _dataset_name(ctx, prefix: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in ctx.unique_name(prefix))[:48]


def _refusal(call) -> tuple:
    """The refusal's code and message, without the trailing per-request detail KMS appends."""
    try:
        made = call()
    except ClientError as exc:
        return _code_and_head(exc)
    raise AssertionError(f"the request was expected to be refused but created dataset {made.get('datasetId')!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDataset with a customer key checks the caller's own KMS access: a caller holding Decrypt
    and DescribeKey but not GenerateDataKey on the key is refused, and the same call passes once granted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/datasets-encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    bac = ctx.client("bedrock-agentcore-control")

    key_arn = kms.create_key(Description="sim2real dataset caller permission key", KeySpec="SYMMETRIC_DEFAULT",
                             KeyUsage="ENCRYPT_DECRYPT", Policy=_service_key_policy(ctx.account),
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", key_arn), (
        f"CreateKey returned an ARN of {len(key_arn)} chars that is not a key ARN in this account and Region"
    )

    role = ctx.unique_name("sim2real-xsvc-dskms-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN that is not this account's role of the requested name"
    )
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="datasets",
                        PolicyDocument=_grant_doc(key_arn, ["kms:Decrypt", "kms:DescribeKey"]))
    ctx.on_cleanup(_quiet_if_gone(
        lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName="datasets"), "NoSuchEntity"))
    caller, session_arn = _caller_client(ctx, role_arn)
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}", (
        "GetCallerIdentity under the assumed role reports an ARN other than the role's named session"
    )

    def create(name: str, **extra):
        return caller.create_dataset(datasetName=name, schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
                                     source={"inlineExamples": {"examples": [_EXAMPLE]}},
                                     tags={"sim2real": CHECK}, **extra)

    plain_name = _dataset_name(ctx, "sim2real_dsplain")
    plain = None
    for attempt in range(10):
        try:
            plain = create(plain_name)
            break
        except ClientError as exc:
            # the role's inline policy takes effect eventually; only that denial is waited out
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert plain is not None, "CreateDataset without a key returned nothing"
    ctx.on_cleanup(lambda d=plain["datasetId"]: _remove_dataset(bac, d))
    assert _DATASET_ID.fullmatch(plain["datasetId"]), "CreateDataset returned an id outside the dataset id pattern"
    plain_ready = _settle(bac, plain["datasetId"])
    assert plain_ready["status"] == "ACTIVE", (
        f"the role's dataset without a customer key settled {plain_ready['status']!r}, expected 'ACTIVE'"
    )

    keyed_name = _dataset_name(ctx, "sim2real_dskeyed")
    expected = ("AccessDeniedException",
                f"The caller does not have permission to use the KMS key: {key_arn}. User: {session_arn} "
                f"is not authorized to perform: kms:GenerateDataKey on resource: {key_arn} "
                "because no identity-based policy allows the kms:GenerateDataKey action")
    got = _refusal(lambda: create(keyed_name, kmsKeyArn=key_arn))
    assert got == expected, f"CreateDataset by a caller without GenerateDataKey answered {got!r}, expected {expected!r}"
    assert _datasets_named(bac, keyed_name) == [], "the refused CreateDataset left a dataset with its name"

    iam.put_role_policy(RoleName=role, PolicyName="datasets", PolicyDocument=_grant_doc(
        key_arn, ["kms:Decrypt", "kms:DescribeKey", "kms:GenerateDataKey"]))
    keyed = None
    for attempt in range(10):
        try:
            keyed = create(keyed_name, kmsKeyArn=key_arn)
            break
        except ClientError as exc:
            # the added permission takes effect eventually; only the refusal graded above is waited out
            if _code_and_head(exc) != expected or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert keyed is not None, "CreateDataset with the granted key returned nothing"
    ctx.on_cleanup(lambda d=keyed["datasetId"]: _remove_dataset(bac, d))
    assert _DATASET_ID.fullmatch(keyed["datasetId"]) and keyed["datasetId"] != plain["datasetId"], (
        "the granted CreateDataset returned an id outside the pattern or the first dataset's id"
    )
    keyed_ready = _settle(bac, keyed["datasetId"])
    assert (keyed_ready["status"], keyed_ready["datasetName"]) == ("ACTIVE", keyed_name), (
        f"the granted dataset settled {keyed_ready['status']!r} named {keyed_ready['datasetName']!r}"
    )
    assert keyed_ready.get("kmsKeyArn") == key_arn, (
        f"the granted dataset reports a key ARN of {len(keyed_ready.get('kmsKeyArn') or '')} chars, not the key it was given"
    )
    assert _datasets_named(bac, keyed_name) == [keyed["datasetId"]], (
        "ListDatasets does not show exactly the one granted dataset under the retried name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
