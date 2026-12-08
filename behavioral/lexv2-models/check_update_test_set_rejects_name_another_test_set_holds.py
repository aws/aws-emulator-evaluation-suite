"""update-test-set-rejects-name-another-test-set-holds."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-test-set-rejects-name-another-test-set-holds"
GROUP = "test-workbench"
SERVICES = ["lexv2-models"]

_ID = re.compile(r"[0-9a-zA-Z]{10}")
_LINES = (("play some jazz music", "PlayMusic"), ("put on a rock song", "PlayMusic"))


def _source_csv() -> bytes:
    text = ["Line #,Conversation #,Source,Input,Expected Output Intent"]
    text += [f"{i},N/A,User,{u},{intent}" for i, (u, intent) in enumerate(_LINES, start=1)]
    return ("\n".join(text) + "\n").encode()


def _rejection(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call raises, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call should have been refused; it answered {answer!r}")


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


def _poll(ctx, read, ok, what: str, cap_s: float):
    """Read until ``ok(value)`` within the check's remaining time; raise naming the last value."""
    left = ctx.time_left()
    budget = min(cap_s, left - 45) if left is not None else cap_s
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _exists(lex, test_set_id: str) -> bool:
    try:
        lex.describe_test_set(testSetId=test_set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _drop_test_set(lex, test_set_id: str) -> None:
    """Delete a test set and wait for it to be gone, so the bucket it stores into outlives it."""
    if not _exists(lex, test_set_id):
        return
    lex.delete_test_set(testSetId=test_set_id)
    deadline = time.monotonic() + 40
    while _exists(lex, test_set_id):
        if time.monotonic() > deadline:
            raise AssertionError("test set still described 40s after DeleteTestSet")
        time.sleep(2)


def _listed(lex, wanted: set) -> dict:
    """test set id -> name for every listed test set whose id is in ``wanted``, across pages."""
    seen, token = {}, None
    for _ in range(50):
        page = lex.list_test_sets(maxResults=50, **({"nextToken": token} if token else {}))
        seen.update({t["testSetId"]: t["testSetName"] for t in page["testSets"] if t["testSetId"] in wanted})
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError("ListTestSets kept returning a nextToken after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTestSet refuses to rename a test set to a name another test set holds with a
    PreconditionFailedException, keeping both names, and accepts a free name for the same set.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_UpdateTestSet.html
    """
    lex = ctx.client("lexv2-models")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-lexren-").lower()
    role = ctx.unique_name("sim2real-behav-lexren-")
    held_name = ctx.unique_name("sim2real-behav-lexren-x-")
    own_name = ctx.unique_name("sim2real-behav-lexren-y-")
    free_name = ctx.unique_name("sim2real-behav-lexren-z-")

    made = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="input/lines.csv", Body=_source_csv())

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    rights = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="lines-bucket", PolicyDocument=json.dumps(rights))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no read that reports when a new role is assumable by Lex
    time.sleep(12)

    def imported(name: str) -> str:
        import_id = lex.create_upload_url()["importId"]
        assert _ID.fullmatch(import_id), f"CreateUploadUrl gave an import id of length {len(import_id)}"
        lex.start_import(importId=import_id, mergeStrategy="FailOnConflict", resourceSpecification={
            "testSetImportResourceSpecification": {
                "testSetName": name, "roleArn": role_arn, "modality": "Text",
                "storageLocation": {"s3BucketName": bucket, "s3Path": f"sets/{name}"},
                "importInputLocation": {"s3BucketName": bucket, "s3Path": "input/lines.csv"},
                "testSetTags": {"sim2real": CHECK}}})
        ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=import_id), "ResourceNotFoundException"))
        done = _poll(ctx, lambda: lex.describe_import(importId=import_id),
                     lambda r: r["importStatus"] in ("Completed", "Failed"), "a terminal import", 240)
        assert done["importStatus"] == "Completed", (
            f"import ended {done['importStatus']!r} with reasons {done.get('failureReasons')!r}"
        )
        test_set_id = done["importedResourceId"]
        assert _ID.fullmatch(test_set_id), f"imported test set id has length {len(test_set_id)}"
        ctx.on_cleanup(lambda: _drop_test_set(lex, test_set_id))
        _poll(ctx, lambda: lex.describe_test_set(testSetId=test_set_id),
              lambda r: r["status"] == "Ready", "test set Ready", 120)
        return test_set_id

    holder = imported(held_name)
    mover = imported(own_name)

    got = _rejection(lambda: lex.update_test_set(testSetId=mover, testSetName=held_name))
    want = ("PreconditionFailedException", f"Test Set with name {held_name} already exists. Use another name.")
    assert got == want, f"renaming onto a held name gave {got!r}, expected {want!r}"
    kept = lex.describe_test_set(testSetId=mover)["testSetName"]
    assert kept == own_name, f"the refused rename left the test set named {kept!r}, expected {own_name!r}"
    names = _listed(lex, {holder, mover})
    assert names == {holder: held_name, mover: own_name}, f"ListTestSets after the refused rename: {names!r}"

    renamed = lex.update_test_set(testSetId=mover, testSetName=free_name)
    assert renamed["testSetName"] == free_name, f"UpdateTestSet answered name {renamed['testSetName']!r}"
    described = lex.describe_test_set(testSetId=mover)["testSetName"]
    assert described == free_name, f"DescribeTestSet serves name {described!r}, expected {free_name!r}"
    final = _poll(ctx, lambda: _listed(lex, {holder, mover}),
                  lambda m: m.get(mover) == free_name, "ListTestSets serving the new name", 60)
    assert final == {holder: held_name, mover: free_name}, f"ListTestSets after the rename: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
