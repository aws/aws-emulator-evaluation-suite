"""test-execution-grades-a-mismatched-record-in-its-results-not-its-failure-reasons."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-execution-grades-a-mismatched-record-in-its-results-not-its-failure-reasons"
GROUP = "test-workbench"
SERVICES = ["lexv2-models"]

_ID10 = re.compile(r"[0-9A-Za-z]{10}")
_PHRASES = {
    "CheckBalance": ["what is my balance", "show my account balance", "how much money do i have"],
    "OpenTicket": ["open a support ticket", "i need to report a problem", "file a new ticket"],
}
# (utterance, the intent the record expects); record 2 expects the intent its utterance is not.
_RECORDS = [("what is my balance", "CheckBalance"), ("open a support ticket", "CheckBalance")]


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


def _results(lex, run_id: str, kind: str) -> list:
    """Every result item of one kind, across pages."""
    items, token = [], None
    while True:
        page = lex.list_test_execution_result_items(
            testExecutionId=run_id, resultFilterBy={"resultTypeFilter": kind},
            **({"nextToken": token} if token else {}))
        results = page["testExecutionResults"]
        key = {"OverallTestResults": "overallTestResults",
               "UtteranceLevelResults": "utteranceLevelTestResults"}[kind]
        items += results[key]["items"]
        token = page.get("nextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A run whose test set holds one matching and one mismatching record completes with no failure
    reasons; the mismatch is graded on its own record number in the utterance results.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/test-results-details-test-set.html
    """
    lex, s3, iam = ctx.client("lexv2-models"), ctx.client("s3"), ctx.client("iam")
    bucket, role_arn, role, partition = _workspace(ctx, s3, iam)
    set_id = _test_set(ctx, lex, bucket, role_arn)
    bot_id = _bot(ctx, lex, iam, role_arn, role, partition)

    target = {"botAliasTarget": {"botId": bot_id, "botAliasId": "TSTALIASID", "localeId": "en_US"}}
    started = lex.start_test_execution(testSetId=set_id, target=target, apiMode="NonStreaming",
                                       testExecutionModality="Text")
    run_id = started["testExecutionId"]
    assert _ID10.fullmatch(run_id), f"StartTestExecution answered an id of {len(run_id)} characters"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    final = _until(lambda: lex.describe_test_execution(testExecutionId=run_id),
                   lambda r: r["testExecutionStatus"] in ("Completed", "Failed", "Stopped"),
                   "the test execution", max(30.0, min(900.0, left - 240.0)))
    assert (final["testExecutionStatus"], final.get("failureReasons", [])) == ("Completed", []), (
        f"the run ended {final['testExecutionStatus']!r} with failure reasons {final.get('failureReasons')!r}")
    assert (final["testSetId"], final["target"]) == (set_id, target), (
        f"the run reads test set match {final['testSetId'] == set_id} and target {final['target']!r}")

    overall = _results(lex, run_id, "OverallTestResults")
    assert [(o["totalResultCount"], o["endToEndResultCounts"]) for o in overall] == [
        (2, {"Matched": 1, "Mismatched": 1})], f"the overall results read {overall!r}"
    graded = {}
    for item in _results(lex, run_id, "UtteranceLevelResults"):
        user = item["turnResult"]["user"]
        graded[item["recordNumber"]] = (
            user["input"]["utteranceInput"]["textInput"], user["expectedOutput"]["intent"]["name"],
            user["actualOutput"]["intent"]["name"], user["intentMatchResult"], user["endToEndResult"])
    assert graded == {
        1: ("what is my balance", "CheckBalance", "CheckBalance", "Matched", "Matched"),
        2: ("open a support ticket", "CheckBalance", "OpenTicket", "Mismatched", "Mismatched"),
    }, f"the utterance results by record number read {graded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
