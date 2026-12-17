"""start-test-execution-rejects-a-deleted-test-set-while-its-earlier-run-stays-readable."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-test-execution-rejects-a-deleted-test-set-while-its-earlier-run-stays-readable"
GROUP = "test-workbench"
SERVICES = ["lexv2-models"]

_ID10 = re.compile(r"[0-9A-Za-z]{10}")
_PHRASES = {
    "CheckBalance": ["what is my balance", "show my account balance", "how much money do i have"],
    "OpenTicket": ["open a support ticket", "i need to report a problem", "file a new ticket"],
}
# (utterance, the intent the record expects)
_RECORDS = [("open a support ticket", "OpenTicket")]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _gone(read, what: str, budget_s: float = 180.0) -> None:
    """Poll ``read`` until it answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _workspace(ctx, s3, iam):
    """A tagged bucket with the records CSV, and a role Lex assumes to read and write it."""
    bucket = ctx.unique_name("sim2real-lexrun-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    rows = ["Line #,Conversation #,Source,Input,Expected Output Intent"]
    rows += [f"{i},N/A,User,{said},{intent}" for i, (said, intent) in enumerate(_RECORDS, start=1)]
    s3.put_object(Bucket=bucket, Key="input/records.csv", Body=("\n".join(rows) + "\n").encode())

    role = ctx.unique_name("sim2real-lexrun-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    shape = re.fullmatch(rf"arn:(aws[a-z-]*):iam::{ctx.account}:role/{re.escape(role)}", arn)
    assert shape, f"CreateRole answered an ARN of {len(arn)} characters not naming the role"
    partition = shape.group(1)
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:{partition}:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:{partition}:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="records-access", PolicyDocument=json.dumps(access))
    # fixed-wait: IAM exposes no read that reports when Lex can assume a new role
    time.sleep(15)
    return bucket, arn, role, partition


def _test_set(ctx, lex, bucket: str, role_arn: str) -> str:
    """Import the CSV as a text test set and return its id once the set is Ready."""
    import_id = lex.create_upload_url()["importId"]
    assert _ID10.fullmatch(import_id), f"CreateUploadUrl answered an import id of {len(import_id)} characters"
    lex.start_import(importId=import_id, mergeStrategy="FailOnConflict", resourceSpecification={
        "testSetImportResourceSpecification": {
            "testSetName": ctx.unique_name("sim2real-lexrun-"), "roleArn": role_arn, "modality": "Text",
            "storageLocation": {"s3BucketName": bucket, "s3Path": "stored"},
            "importInputLocation": {"s3BucketName": bucket, "s3Path": "input/records.csv"},
            "testSetTags": {"sim2real": CHECK}}})
    ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=import_id), "ResourceNotFoundException"))
    imported = _until(lambda: lex.describe_import(importId=import_id),
                      lambda r: r["importStatus"] in ("Completed", "Failed"), "the import", 240)
    assert imported["importStatus"] == "Completed", (
        f"the import ended {imported['importStatus']!r} with {imported.get('failureReasons')!r}")
    set_id = imported["importedResourceId"]
    assert _ID10.fullmatch(set_id), f"the import named a test set id of {len(set_id)} characters"
    ctx.on_cleanup(_teardown(lambda: _drop_set(lex, set_id), "ResourceNotFoundException"))
    ready = _until(lambda: lex.describe_test_set(testSetId=set_id),
                   lambda r: r["status"] in ("Ready", "ValidationError"), "the test set", 120)
    assert (ready["status"], ready["numTurns"]) == ("Ready", len(_RECORDS)), (
        f"the test set reads {ready['status']!r} with {ready['numTurns']!r} turns")
    return set_id


def _drop_set(lex, set_id: str) -> None:
    try:
        lex.describe_test_set(testSetId=set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    lex.delete_test_set(testSetId=set_id)
    _gone(lambda: lex.describe_test_set(testSetId=set_id), "the test set")


def _drop_bot(lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    _gone(lambda: lex.describe_bot(botId=bot_id), "the bot")


def _bot(ctx, lex, iam, role_arn: str, role: str, partition: str) -> str:
    """A bot whose DRAFT en_US locale holds both intents and is Built; the role may converse with it."""
    bot_id = lex.create_bot(botName=ctx.unique_name("sim2real-lexrun-"), roleArn=role_arn,
                            dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                            botTags={"sim2real": CHECK})["botId"]
    ctx.on_cleanup(_teardown(lambda: _drop_bot(lex, bot_id), "ResourceNotFoundException"))
    assert _ID10.fullmatch(bot_id), f"CreateBot answered a bot id of {len(bot_id)} characters"
    talk = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["lex:RecognizeText", "lex:RecognizeUtterance"],
        "Resource": f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="bot-conversation", PolicyDocument=json.dumps(talk))
    _until(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available", "the bot", 120)
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US", nluIntentConfidenceThreshold=0.4)
    _until(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US")["botLocaleStatus"],
           lambda s: s == "NotBuilt", "the locale", 120)
    for intent, said in _PHRASES.items():
        lex.create_intent(botId=bot_id, botVersion="DRAFT", localeId="en_US", intentName=intent,
                          sampleUtterances=[{"utterance": u} for u in said])
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US")
    built = _until(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US"),
                   lambda r: r["botLocaleStatus"] in ("Built", "Failed"), "the locale build", 300)
    assert built["botLocaleStatus"] == "Built", (
        f"the locale build ended {built['botLocaleStatus']!r} with {built.get('failureReasons')!r}")
    return bot_id


def _refusal(call):
    """``(code, message)`` of a refused call; an accepted call fails the check with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer!r}")


def _runs_of(lex, set_id: str) -> list:
    """Ids of every listed test execution of one test set, across pages."""
    ids, token = [], None
    while True:
        page = lex.list_test_executions(**({"nextToken": token} if token else {}))
        ids += [e["testExecutionId"] for e in page["testExecutions"] if e["testSetId"] == set_id]
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Once its test set is deleted, a new run of it is refused as ResourceNotFoundException, while the
    run made before the delete still reads Completed and stays the set's only listed run.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/execute-test-set.html
    """
    lex, s3, iam = ctx.client("lexv2-models"), ctx.client("s3"), ctx.client("iam")
    bucket, role_arn, role, partition = _workspace(ctx, s3, iam)
    set_id = _test_set(ctx, lex, bucket, role_arn)
    bot_id = _bot(ctx, lex, iam, role_arn, role, partition)
    target = {"botAliasTarget": {"botId": bot_id, "botAliasId": "TSTALIASID", "localeId": "en_US"}}

    def start():
        return lex.start_test_execution(testSetId=set_id, target=target, apiMode="NonStreaming",
                                        testExecutionModality="Text")

    first = start()["testExecutionId"]
    assert _ID10.fullmatch(first), f"StartTestExecution answered an id of {len(first)} characters"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    done = _until(lambda: lex.describe_test_execution(testExecutionId=first),
                  lambda r: r["testExecutionStatus"] in ("Completed", "Failed", "Stopped"),
                  "the test execution", max(30.0, min(900.0, left - 240.0)))
    assert done["testExecutionStatus"] == "Completed", (
        f"the run on the live set ended {done['testExecutionStatus']!r} with {done.get('failureReasons')!r}")

    lex.delete_test_set(testSetId=set_id)
    _gone(lambda: lex.describe_test_set(testSetId=set_id), "the test set")
    refused = _refusal(start)
    assert refused == ("ResourceNotFoundException", "Failed to retrieve resource since it does not exist"), (
        f"a run of the deleted test set answered {refused!r}")

    kept = lex.describe_test_execution(testExecutionId=first)
    assert (kept["testExecutionStatus"], kept["testSetId"], kept["target"]) == ("Completed", set_id, target), (
        f"the earlier run reads {kept['testExecutionStatus']!r}, set match {kept['testSetId'] == set_id}, "
        f"target {kept['target']!r}")
    listed = _runs_of(lex, set_id)
    assert listed == [first], f"the deleted set lists {len(listed)} runs, earlier run listed {first in listed}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
