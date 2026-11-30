"""update-test-set-renames-what-describe-and-list-serve."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-test-set-renames-what-describe-and-list-serve'
GROUP = 'test-workbench'
SERVICES = ['lexv2-models']

_UTTERANCES = ["what is the weather in the mountains"]
_INTENTS = ["GetForecast"]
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


def _listed(lex) -> list:
    """Every test set summary ListTestSets serves, across all pages."""
    summaries, token = [], None
    while True:
        page = lex.list_test_sets(**({"nextToken": token} if token else {}))
        summaries.extend(page["testSets"])
        token = page.get("nextToken")
        if not token:
            return summaries


def _served_records(lex, test_set_id: str) -> list:
    """The (utterance, expected intent) pairs ListTestSetRecords serves, sorted."""
    records, token = [], None
    while True:
        page = lex.list_test_set_records(testSetId=test_set_id, **({"nextToken": token} if token else {}))
        records.extend(page["testSetRecords"])
        token = page.get("nextToken")
        if not token:
            break
    return sorted(
        (r["turnSpecification"]["userTurn"]["input"]["utteranceInput"]["textInput"],
         r["turnSpecification"]["userTurn"]["expected"]["intent"]["name"])
        for r in records
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateTestSet replaces a Ready test set's name and description: DescribeTestSet and
    ListTestSets serve the new name, the old name is no longer listed, and the records are kept.
    """
    lex = ctx.client("lexv2-models")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-lexupd-").lower()
    role = ctx.unique_name("sim2real-behav-lexupd-role-")
    first = ctx.unique_name("sim2real-behav-lexupd-")
    second = first + "-renamed"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="source/forecast.csv", Body=_csv())

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="workbench-s3", PolicyDocument=json.dumps(access))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no read that reports when a new role is assumable by Lex
    time.sleep(15)

    import_id = lex.create_upload_url()["importId"]
    assert _ID.fullmatch(import_id), f"CreateUploadUrl gave an import id of length {len(import_id)}"
    lex.start_import(importId=import_id, mergeStrategy="FailOnConflict", resourceSpecification={
        "testSetImportResourceSpecification": {
            "testSetName": first, "description": "before the update", "roleArn": role_arn,
            "modality": "Text", "storageLocation": {"s3BucketName": bucket, "s3Path": "stored"},
            "importInputLocation": {"s3BucketName": bucket, "s3Path": "source/forecast.csv"},
            "testSetTags": {"sim2real": CHECK}}})
    ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=import_id), "ResourceNotFoundException"))
    imported = _poll(lambda: lex.describe_import(importId=import_id),
                     lambda r: r["importStatus"] == "Completed", "the import", 240)
    test_set_id = imported["importedResourceId"]
    assert _ID.fullmatch(test_set_id), f"the import reports a test set id of length {len(test_set_id)}"
    ctx.on_cleanup(lambda: _delete_test_set(lex, test_set_id, 120))
    _poll(lambda: lex.describe_test_set(testSetId=test_set_id),
          lambda r: r["status"] == "Ready", "the imported test set", 120)

    updated = lex.update_test_set(testSetId=test_set_id, testSetName=second, description="after the update")
    assert (updated["testSetName"], updated["description"]) == (second, "after the update"), (
        f"UpdateTestSet answered name/description {(updated['testSetName'], updated['description'])!r}"
    )

    read = _poll(lambda: lex.describe_test_set(testSetId=test_set_id),
                 lambda r: r["testSetName"] == second, "the renamed test set", 60)
    assert read["description"] == "after the update", f"description read back {read['description']!r}"
    assert read["status"] == "Ready", f"renamed test set status {read['status']!r}"
    assert read["numTurns"] == len(_UTTERANCES), f"renamed test set holds {read['numTurns']!r} turns"

    assert _served_records(lex, test_set_id) == sorted(zip(_UTTERANCES, _INTENTS)), (
        "the renamed test set no longer serves the uploaded records"
    )

    listed = _poll(lambda: _listed(lex),
                   lambda ts: any(t["testSetName"] == second for t in ts), "the renamed listing", 60)
    own = [t for t in listed if t["testSetId"] == test_set_id]
    assert len(own) == 1, f"ListTestSets serves {len(own)} entries for the renamed test set"
    assert (own[0]["testSetName"], own[0]["description"]) == (second, "after the update"), (
        f"ListTestSets serves name/description {(own[0]['testSetName'], own[0].get('description'))!r}"
    )
    assert [t["testSetId"] for t in listed if t["testSetName"] == second] == [test_set_id], (
        "ListTestSets serves the new name on an entry other than the renamed test set"
    )
    assert all(t["testSetName"] != first for t in listed), (
        "ListTestSets still lists a test set under the old name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
