"""start-import-rejects-test-set-name-already-taken."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-import-rejects-test-set-name-already-taken"
GROUP = "test-workbench"
SERVICES = ["lexv2-models"]

_ID = re.compile(r"[0-9a-zA-Z]{10}")
_ROWS = (
    ("order a large pizza", "OrderPizza"),
    ("i want a pizza delivered", "OrderPizza"),
)


def _csv_bytes() -> bytes:
    lines = ["Line #,Conversation #,Source,Input,Expected Output Intent"]
    lines += [f"{i},N/A,User,{text},{intent}" for i, (text, intent) in enumerate(_ROWS, start=1)]
    return ("\n".join(lines) + "\n").encode()


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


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


def _until(ctx, read, settled, what: str, cap_s: float):
    """Read until ``settled(value)`` holds inside the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    budget = min(cap_s, left - 45) if left is not None else cap_s
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _test_set_present(lex, test_set_id: str) -> bool:
    try:
        lex.describe_test_set(testSetId=test_set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _remove_test_set(lex, test_set_id: str) -> None:
    """Delete a test set and wait until it is no longer described, so its bucket outlives it."""
    if not _test_set_present(lex, test_set_id):
        return
    lex.delete_test_set(testSetId=test_set_id)
    deadline = time.monotonic() + 40
    while _test_set_present(lex, test_set_id):
        if time.monotonic() > deadline:
            raise AssertionError("test set still described 40s after DeleteTestSet")
        time.sleep(2)


def _names_to_ids(lex, names: set) -> dict:
    """Every listed test set whose name is one of ``names``, mapped name -> list of ids."""
    found: dict = {}
    token = None
    for _ in range(50):
        page = lex.list_test_sets(maxResults=50, **({"nextToken": token} if token else {}))
        for ts in page["testSets"]:
            if ts["testSetName"] in names:
                found.setdefault(ts["testSetName"], []).append(ts["testSetId"])
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListTestSets kept returning a nextToken after 50 pages")


def _listed_import_ids(lex) -> set:
    """The import ids ListImports reports for test set imports, every page."""
    ids, token = set(), None
    flt = [{"name": "ImportResourceType", "values": ["TestSet"], "operator": "EQ"}]
    for _ in range(50):
        page = lex.list_imports(filters=flt, maxResults=100, **({"nextToken": token} if token else {}))
        ids.update(i["importId"] for i in page["importSummaries"])
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListImports kept returning a nextToken after 50 pages")


def _import(ctx, lex, import_id: str, spec: dict) -> str:
    """Start a test set import, wait for it to complete and return the imported test set id."""
    lex.start_import(importId=import_id, mergeStrategy="FailOnConflict", resourceSpecification=spec)
    ctx.on_cleanup(_teardown(lambda i=import_id: lex.delete_import(importId=i), "ResourceNotFoundException"))
    done = _until(ctx, lambda: lex.describe_import(importId=import_id),
                  lambda r: r["importStatus"] in ("Completed", "Failed"), "the import", 240)
    assert done["importStatus"] == "Completed", (
        f"import ended {done['importStatus']!r} with reasons {done.get('failureReasons')!r}"
    )
    test_set_id = done["importedResourceId"]
    assert _ID.fullmatch(test_set_id), f"imported test set id has length {len(test_set_id)}"
    ctx.on_cleanup(lambda t=test_set_id: _remove_test_set(lex, t))
    ready = _until(ctx, lambda: lex.describe_test_set(testSetId=test_set_id),
                   lambda r: r["status"] in ("Ready", "ValidationError"), "the test set", 120)
    assert ready["status"] == "Ready", f"test set ended in status {ready['status']!r}"
    return test_set_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartImport refuses a test set import whose name an existing test set holds with a 409
    ConflictException naming that test set, and records neither an import nor a second test set.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_StartImport.html
    """
    lex = ctx.client("lexv2-models")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-lexdup-").lower()
    role = ctx.unique_name("sim2real-behav-lexdup-")
    taken = ctx.unique_name("sim2real-behav-lexdup-a-")
    other = ctx.unique_name("sim2real-behav-lexdup-b-")

    made = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="source/utterances.csv", Body=_csv_bytes())

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="test-set-bucket", PolicyDocument=json.dumps(grant))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no read that reports when a new role is assumable by Lex
    time.sleep(12)

    def spec(name: str) -> dict:
        return {"testSetImportResourceSpecification": {
            "testSetName": name, "roleArn": role_arn, "modality": "Text",
            "storageLocation": {"s3BucketName": bucket, "s3Path": f"stored/{name}"},
            "importInputLocation": {"s3BucketName": bucket, "s3Path": "source/utterances.csv"},
            "testSetTags": {"sim2real": CHECK}}}

    first_id = lex.create_upload_url()["importId"]
    assert _ID.fullmatch(first_id), f"CreateUploadUrl gave an import id of length {len(first_id)}"
    held = _import(ctx, lex, first_id, spec(taken))

    second_id = lex.create_upload_url()["importId"]
    assert _ID.fullmatch(second_id), f"CreateUploadUrl gave an import id of length {len(second_id)}"
    assert second_id != first_id, "CreateUploadUrl issued the same import id twice"
    got = _refusal(lambda: lex.start_import(
        importId=second_id, mergeStrategy="FailOnConflict", resourceSpecification=spec(taken)))
    want = ("ConflictException",
            f"Could not perform Import operation, since the Test Set (id: {held}) with the same name "
            f"{taken} already exists")
    assert got == want, f"importing a second test set named like the first gave {got!r}, expected {want!r}"

    missing = _refusal(lambda: lex.describe_import(importId=second_id))
    assert missing == ("ResourceNotFoundException",
                       "Unable to describe the specified Resource because it couldn't be found"), (
        f"describing the refused import gave {missing!r}"
    )
    listed = _until(ctx, lambda: _listed_import_ids(lex), lambda ids: first_id in ids,
                    "ListImports showing the completed import", 60)
    assert second_id not in listed, "ListImports lists the refused import"
    owners = _names_to_ids(lex, {taken})
    assert owners == {taken: [held]}, f"test sets named like the refused import: {owners!r}"

    fresh = _import(ctx, lex, second_id, spec(other))
    assert fresh != held, "the import under a free name reused the existing test set id"
    both = _until(ctx, lambda: _names_to_ids(lex, {taken, other}),
                  lambda m: other in m, "ListTestSets showing the second test set", 60)
    assert both == {taken: [held], other: [fresh]}, f"test sets after the second import: {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
