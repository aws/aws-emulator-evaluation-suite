"""test-set-import-serves-uploaded-records."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'test-set-import-serves-uploaded-records'
GROUP = 'test-workbench'
SERVICES = ['lexv2-models']

_UTTERANCES = ["where is my parcel right now", "track the parcel I ordered", "cancel my parcel delivery"]
_INTENTS = ["TrackParcel", "TrackParcel", "CancelParcel"]
_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _csv() -> bytes:
    rows = ["Line #,Conversation #,Source,Input,Expected Output Intent"]
    for n, (text, intent) in enumerate(zip(_UTTERANCES, _INTENTS), start=1):
        rows.append(f"{n},N/A,User,{text},{intent}")
    return ("\n".join(rows) + "\n").encode()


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


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _gone(lex, test_set_id: str) -> bool:
    try:
        lex.describe_test_set(testSetId=test_set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_test_set(lex, test_set_id: str, budget_s: float) -> None:
    if _gone(lex, test_set_id):
        return
    lex.delete_test_set(testSetId=test_set_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lex.describe_test_set(testSetId=test_set_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"test set still readable {budget_s:.0f}s after DeleteTestSet")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A test set imported from a CSV in the caller's bucket becomes Ready and serves back each
    uploaded utterance with its expected intent; once deleted it is no longer found.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/create-test-set-from-CSV.html
    """
    lex = ctx.client("lexv2-models")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-lexts-").lower()
    role = ctx.unique_name("sim2real-behav-lexts-role-")
    name = ctx.unique_name("sim2real-behav-lexts-")
    tag = {"sim2real": CHECK}

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="input/records.csv", Body=_csv())

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="test-set-storage", PolicyDocument=json.dumps(access))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no read that reports when a new role is assumable by Lex
    time.sleep(15)

    import_id = lex.create_upload_url()["importId"]
    assert _ID.fullmatch(import_id), f"CreateUploadUrl gave an import id of length {len(import_id)}"
    started = lex.start_import(
        importId=import_id,
        mergeStrategy="FailOnConflict",
        resourceSpecification={"testSetImportResourceSpecification": {
            "testSetName": name,
            "roleArn": role_arn,
            "modality": "Text",
            "storageLocation": {"s3BucketName": bucket, "s3Path": "store"},
            "importInputLocation": {"s3BucketName": bucket, "s3Path": "input/records.csv"},
            "testSetTags": tag,
        }},
    )
    ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=import_id), "ResourceNotFoundException"))
    assert started["importId"] == import_id, f"StartImport echoed import id of shape {len(started['importId'])}"

    imported = _poll(lambda: lex.describe_import(importId=import_id),
                     lambda r: r["importStatus"] == "Completed", "the import", 240)
    assert imported["importStatus"] == "Completed", (
        f"import ended {imported['importStatus']!r} with reasons {imported.get('failureReasons')!r}"
    )
    test_set_id = imported["importedResourceId"]
    assert _ID.fullmatch(test_set_id), f"the import reports a test set id of length {len(test_set_id)}"
    ctx.on_cleanup(lambda: _delete_test_set(lex, test_set_id, 120))
    assert imported["importedResourceName"] == name, (
        f"import reports resource name {imported.get('importedResourceName')!r}, expected {name!r}"
    )

    described = _poll(lambda: lex.describe_test_set(testSetId=test_set_id),
                      lambda r: r["status"] == "Ready", "the test set", 120)
    assert described["status"] == "Ready", f"test set ended in status {described['status']!r}"
    assert described["testSetName"] == name, f"test set name was {described['testSetName']!r}"
    assert described["modality"] == "Text", f"test set modality was {described['modality']!r}"
    assert described["numTurns"] == len(_UTTERANCES), (
        f"test set reports {described['numTurns']!r} turns, expected {len(_UTTERANCES)}"
    )

    records, token = [], None
    while True:
        page = lex.list_test_set_records(testSetId=test_set_id, **({"nextToken": token} if token else {}))
        records.extend(page["testSetRecords"])
        token = page.get("nextToken")
        if not token:
            break
    served = sorted(
        (r["turnSpecification"]["userTurn"]["input"]["utteranceInput"]["textInput"],
         r["turnSpecification"]["userTurn"]["expected"]["intent"]["name"])
        for r in records
    )
    assert served == sorted(zip(_UTTERANCES, _INTENTS)), f"test set records served {served!r}"

    _delete_test_set(lex, test_set_id, 120)
    try:
        lex.describe_test_set(testSetId=test_set_id)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("a deleted test set was still described")
    assert err == ("ResourceNotFoundException", "Failed to retrieve resource since it does not exist"), (
        f"describing the deleted test set gave {err!r}"
    )
    try:
        lex.delete_test_set(testSetId=test_set_id)
    except ClientError as exc:
        again = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("deleting an already deleted test set succeeded")
    assert again == ("PreconditionFailedException", "Failed to retrieve resource since it does not exist"), (
        f"deleting the deleted test set again gave {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
