"""start-import-rejects-malformed-test-set-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'start-import-rejects-malformed-test-set-name'
GROUP = 'test-workbench'
SERVICES = ['lexv2-models']

_UTTERANCES = ["book a table for two tonight", "reserve dinner for four"]
_INTENTS = ["BookTable", "BookTable"]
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartImport refuses a test set name with two separators in a row and creates no import,
    while the same request with the legal single-separator name imports a Ready test set.
    """
    lex = ctx.client("lexv2-models")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-lexbad-").lower()
    role = ctx.unique_name("sim2real-behav-lexbad-role-")
    legal = ctx.unique_name("sim2real-behav-lexbad-")
    malformed = legal.replace("sim2real-", "sim2real--", 1)

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/set.csv", Body=_csv())

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="storage", PolicyDocument=json.dumps(access))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    def spec(test_set_name: str) -> dict:
        return {"testSetImportResourceSpecification": {
            "testSetName": test_set_name, "roleArn": role_arn, "modality": "Text",
            "storageLocation": {"s3BucketName": bucket, "s3Path": "kept"},
            "importInputLocation": {"s3BucketName": bucket, "s3Path": "in/set.csv"},
            "testSetTags": {"sim2real": CHECK}}}

    refused_id = lex.create_upload_url()["importId"]
    assert _ID.fullmatch(refused_id), f"CreateUploadUrl gave an import id of length {len(refused_id)}"
    try:
        accepted = lex.start_import(importId=refused_id, mergeStrategy="FailOnConflict",
                                    resourceSpecification=spec(malformed))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=refused_id), "ResourceNotFoundException"))
        raise AssertionError(f"an import named with a doubled separator was accepted: {accepted['importStatus']!r}")
    assert got == ("ValidationException", (
        "1 validation error detected: Value at "
        "'resourceSpecification.testSetImportResourceSpecification.testSetName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ^([0-9a-zA-Z][_-]?){1,100}$"
    )), f"StartImport with a doubled separator in the name answered {got!r}"

    try:
        lex.describe_import(importId=refused_id)
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("the refused import id was describable as an import")
    assert absent == ("ResourceNotFoundException",
                      "Unable to describe the specified Resource because it couldn't be found"), (
        f"describing the refused import answered {absent!r}"
    )

    # fixed-wait: IAM exposes no read that reports when a new role is assumable by Lex
    time.sleep(15)
    control_id = lex.create_upload_url()["importId"]
    assert _ID.fullmatch(control_id), f"CreateUploadUrl gave an import id of length {len(control_id)}"
    lex.start_import(importId=control_id, mergeStrategy="FailOnConflict", resourceSpecification=spec(legal))
    ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=control_id), "ResourceNotFoundException"))
    imported = _poll(lambda: lex.describe_import(importId=control_id),
                     lambda r: r["importStatus"] == "Completed", "the control import", 240)
    assert imported["importStatus"] == "Completed", (
        f"the legal-name import ended {imported['importStatus']!r}: {imported.get('failureReasons')!r}"
    )
    test_set_id = imported["importedResourceId"]
    assert _ID.fullmatch(test_set_id), f"the import reports a test set id of length {len(test_set_id)}"
    ctx.on_cleanup(lambda: _delete_test_set(lex, test_set_id, 120))
    ready = _poll(lambda: lex.describe_test_set(testSetId=test_set_id),
                  lambda r: r["status"] == "Ready", "the control test set", 120)
    assert (ready["status"], ready["testSetName"]) == ("Ready", legal), (
        f"control test set read back as {(ready['status'], ready['testSetName'])!r}"
    )

    names, token = set(), None
    while True:
        page = lex.list_test_sets(**({"nextToken": token} if token else {}))
        names.update(t["testSetName"] for t in page["testSets"])
        token = page.get("nextToken")
        if not token:
            break
    assert legal in names and malformed not in names, (
        f"own names listed: legal={legal in names!r}, malformed={malformed in names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
