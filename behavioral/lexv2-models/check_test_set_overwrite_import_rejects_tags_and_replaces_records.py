"""test-set-overwrite-import-rejects-tags-and-replaces-records."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-set-overwrite-import-rejects-tags-and-replaces-records"
GROUP = "test-workbench"
SERVICES = ["lexv2-models"]

_ID = re.compile(r"[0-9a-zA-Z]{10}")
_FIRST = (("check my account balance", "CheckBalance"), ("how much money do i have", "CheckBalance"))
_SECOND = (
    ("send money to my sister", "TransferFunds"),
    ("move fifty dollars to savings", "TransferFunds"),
    ("what is my balance today", "CheckBalance"),
)


def _rows_csv(rows) -> bytes:
    out = ["Line #,Conversation #,Source,Input,Expected Output Intent"]
    out += [f"{n},N/A,User,{text},{intent}" for n, (text, intent) in enumerate(rows, start=1)]
    return ("\n".join(out) + "\n").encode()


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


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


def _settle(ctx, read, ok, what: str, cap_s: float):
    """Poll ``read`` until ``ok`` holds within the remaining check time, else raise with the last read."""
    left = ctx.time_left()
    budget = min(cap_s, left - 45) if left is not None else cap_s
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _described(lex, test_set_id: str) -> bool:
    try:
        lex.describe_test_set(testSetId=test_set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _delete_test_set(lex, test_set_id: str) -> None:
    """Delete the test set and wait until it is no longer described, so its bucket outlives it."""
    if not _described(lex, test_set_id):
        return
    lex.delete_test_set(testSetId=test_set_id)
    deadline = time.monotonic() + 40
    while _described(lex, test_set_id):
        if time.monotonic() > deadline:
            raise AssertionError("test set still described 40s after DeleteTestSet")
        time.sleep(2)


def _records(lex, test_set_id: str) -> list:
    """(utterance, expected intent) of every record, all pages, sorted."""
    got, token = [], None
    for _ in range(50):
        page = lex.list_test_set_records(testSetId=test_set_id, **({"nextToken": token} if token else {}))
        for rec in page["testSetRecords"]:
            turn = rec["turnSpecification"]["userTurn"]
            got.append((turn["input"]["utteranceInput"]["textInput"], turn["expected"]["intent"]["name"]))
        token = page.get("nextToken")
        if not token:
            return sorted(got)
    raise AssertionError("ListTestSetRecords kept returning a nextToken after 50 pages")


def _completed(ctx, lex, import_id: str) -> dict:
    done = _settle(ctx, lambda: lex.describe_import(importId=import_id),
                   lambda r: r["importStatus"] in ("Completed", "Failed"), "a terminal import status", 240)
    assert done["importStatus"] == "Completed", (
        f"import ended {done['importStatus']!r} with reasons {done.get('failureReasons')!r}"
    )
    return done


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Overwrite test set import that carries tags is refused with a ValidationException and
    leaves the records alone; the same import without tags replaces them in the same test set.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_TestSetImportResourceSpecification.html
    """
    lex = ctx.client("lexv2-models")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-lexow-").lower()
    role = ctx.unique_name("sim2real-behav-lexow-")
    name = ctx.unique_name("sim2real-behav-lexow-")

    made = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="csv/first.csv", Body=_rows_csv(_FIRST))
    s3.put_object(Bucket=bucket, Key="csv/second.csv", Body=_rows_csv(_SECOND))

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="csv-and-store", PolicyDocument=json.dumps(access))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no read that reports when a new role is assumable by Lex
    time.sleep(12)

    def spec(key: str, tagged: bool) -> dict:
        body = {"testSetName": name, "roleArn": role_arn, "modality": "Text",
                "storageLocation": {"s3BucketName": bucket, "s3Path": "kept"},
                "importInputLocation": {"s3BucketName": bucket, "s3Path": key}}
        if tagged:
            body["testSetTags"] = {"sim2real": CHECK}
        return {"testSetImportResourceSpecification": body}

    first = lex.create_upload_url()["importId"]
    assert _ID.fullmatch(first), f"CreateUploadUrl gave an import id of length {len(first)}"
    lex.start_import(importId=first, mergeStrategy="FailOnConflict", resourceSpecification=spec("csv/first.csv", True))
    ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=first), "ResourceNotFoundException"))
    test_set_id = _completed(ctx, lex, first)["importedResourceId"]
    assert _ID.fullmatch(test_set_id), f"imported test set id has length {len(test_set_id)}"
    ctx.on_cleanup(lambda: _delete_test_set(lex, test_set_id))
    _settle(ctx, lambda: lex.describe_test_set(testSetId=test_set_id),
            lambda r: r["status"] == "Ready", "test set Ready", 120)
    assert _records(lex, test_set_id) == sorted(_FIRST), "the first import did not serve its own rows"

    again = lex.create_upload_url()["importId"]
    assert _ID.fullmatch(again), f"CreateUploadUrl gave an import id of length {len(again)}"
    got = _refused(lambda: lex.start_import(
        importId=again, mergeStrategy="Overwrite", resourceSpecification=spec("csv/second.csv", True)))
    want = ("ValidationException",
            "Tags are not supported when overwriting test set. Remove the tags and try your request again.")
    assert got == want, f"an Overwrite import with tags gave {got!r}, expected {want!r}"
    kept = _records(lex, test_set_id)
    assert kept == sorted(_FIRST), f"records after the refused overwrite: {kept!r}"
    turns = lex.describe_test_set(testSetId=test_set_id)["numTurns"]
    assert turns == len(_FIRST), f"test set reports {turns!r} turns after the refused overwrite"

    lex.start_import(importId=again, mergeStrategy="Overwrite", resourceSpecification=spec("csv/second.csv", False))
    ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=again), "ResourceNotFoundException"))
    replaced = _completed(ctx, lex, again)
    assert replaced["importedResourceId"] == test_set_id, "the Overwrite import landed in a different test set"
    assert replaced["mergeStrategy"] == "Overwrite", f"import reports merge strategy {replaced['mergeStrategy']!r}"
    after = _settle(ctx, lambda: lex.describe_test_set(testSetId=test_set_id),
                    lambda r: r["status"] == "Ready" and r["numTurns"] == len(_SECOND),
                    "test set Ready with the replacement turns", 120)
    assert after["testSetName"] == name, f"test set name changed to {after['testSetName']!r}"
    served = _records(lex, test_set_id)
    assert served == sorted(_SECOND), f"records after the overwrite: {served!r}, expected {sorted(_SECOND)!r}"
    held = lex.list_tags_for_resource(
        resourceARN=f"arn:aws:lex:{ctx.region}:{ctx.account}:test-set/{test_set_id}")["tags"]
    assert held == {"sim2real": CHECK}, f"the overwritten test set carries tags {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
