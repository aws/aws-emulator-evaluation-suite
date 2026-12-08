"""start-test-execution-rejects-an-alias-id-the-target-bot-lacks."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'start-test-execution-rejects-an-alias-id-the-target-bot-lacks'
GROUP = 'test-workbench'
SERVICES = ['lexv2-models']

_TEN = re.compile(r"[0-9A-Za-z]{10}")
_ROWS = [("show me where my order is", "LocateOrder"), ("please call off my order", "DropOrder")]


def _undo(action, *gone_codes: str):
    """A cleanup that runs ``action`` and tolerates only the resource's own not-found codes."""

    def cleanup() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _settle(read, until, label: str, budget_s: float):
    """Re-read until ``until(value)`` holds, failing with the last value past ``budget_s``."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if until(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} never settled in {budget_s:.0f}s; last saw {value!r}")
        time.sleep(2)


def _refusal(call):
    """``(code, message)`` of the refusal; an accepted call fails the check, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {answer!r}")


def _masked(message: str, **ids: str) -> str:
    """The message with each run-specific id replaced by ``{name}``; each id must appear in it."""
    for name, value in ids.items():
        assert value in message, f"the refusal message does not name the {name} the request sent"
        message = message.replace(value, "{" + name + "}")
    return message


def _wait_gone(read, code: str, label: str, budget_s: float = 180) -> None:
    stop = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _drop_test_set(lex, test_set_id: str) -> None:
    lex.delete_test_set(testSetId=test_set_id)
    _wait_gone(lambda: lex.describe_test_set(testSetId=test_set_id), "ResourceNotFoundException", "test set")


def _storage(ctx, s3, iam, label: str):
    """A tagged bucket holding the test-set CSV and a Lex-trusted role that may read and write it."""
    bucket = ctx.unique_name("sim2real-behav-lexwb-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_undo(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": label}]})
    lines = ["Line #,Conversation #,Source,Input,Expected Output Intent"]
    lines += [f"{n},N/A,User,{text},{intent}" for n, (text, intent) in enumerate(_ROWS, start=1)]
    s3.put_object(Bucket=bucket, Key="source/rows.csv", Body=("\n".join(lines) + "\n").encode())

    role = ctx.unique_name("sim2real-behav-lexwb-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "lexv2.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": label}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(role), role_arn), (
        f"CreateRole returned an ARN of unexpected form ({len(role_arn)} characters)"
    )
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="workbench-storage", PolicyDocument=json.dumps(grant))
    # fixed-wait: no IAM read reports when a new role becomes assumable by the service
    time.sleep(15)
    return bucket, role_arn


def _ready_test_set(ctx, lex, bucket: str, role_arn: str, label: str):
    """Import the CSV as a text test set and return its id and name once it is Ready."""
    name = ctx.unique_name("sim2real-behav-lexwb-")
    upload = lex.create_upload_url()["importId"]
    assert _TEN.fullmatch(upload), f"CreateUploadUrl gave an import id of {len(upload)} characters"
    lex.start_import(importId=upload, mergeStrategy="FailOnConflict", resourceSpecification={
        "testSetImportResourceSpecification": {
            "testSetName": name, "roleArn": role_arn, "modality": "Text",
            "storageLocation": {"s3BucketName": bucket, "s3Path": "kept"},
            "importInputLocation": {"s3BucketName": bucket, "s3Path": "source/rows.csv"},
            "testSetTags": {"sim2real": label}}})
    ctx.on_cleanup(_undo(lambda: lex.delete_import(importId=upload), "ResourceNotFoundException"))
    done = _settle(lambda: lex.describe_import(importId=upload),
                   lambda r: r["importStatus"] in ("Completed", "Failed"), "the test-set import", budget_s=240)
    assert done["importStatus"] == "Completed", f"the import ended {done['importStatus']!r}: {done.get('failureReasons')!r}"
    test_set_id = done["importedResourceId"]
    assert _TEN.fullmatch(test_set_id), f"the import named a test set id of {len(test_set_id)} characters"
    ctx.on_cleanup(_undo(lambda: _drop_test_set(lex, test_set_id), "ResourceNotFoundException"))
    held = _settle(lambda: lex.describe_test_set(testSetId=test_set_id),
                   lambda r: r["status"] in ("Ready", "ValidationError"), "the test set", budget_s=120)
    assert (held["status"], held["modality"], held["numTurns"]) == ("Ready", "Text", len(_ROWS)), (
        f"the test set reads status {held['status']!r}, modality {held['modality']!r}, turns {held['numTurns']!r}"
    )
    return test_set_id, name


def _built_bot(ctx, lex, role_arn: str, label: str) -> str:
    """A bot whose en_US draft locale knows both intents and is Built."""
    bot_id = lex.create_bot(botName=ctx.unique_name("sim2real-behav-lexwb-"), roleArn=role_arn,
                            dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                            botTags={"sim2real": label})["botId"]
    ctx.on_cleanup(_undo(lambda: _drop_bot(lex, bot_id), "ResourceNotFoundException"))
    assert _TEN.fullmatch(bot_id), f"CreateBot gave a bot id of {len(bot_id)} characters"
    _settle(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available", "the bot", budget_s=120)
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US", nluIntentConfidenceThreshold=0.4)
    _settle(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US")["botLocaleStatus"],
            lambda s: s == "NotBuilt", "the new locale", budget_s=120)
    phrases = {"LocateOrder": ["where is my order", "track my order", "show my order status"],
               "DropOrder": ["cancel my order", "call off the order", "drop my order please"]}
    for intent, said in phrases.items():
        lex.create_intent(botId=bot_id, botVersion="DRAFT", localeId="en_US", intentName=intent,
                          sampleUtterances=[{"utterance": u} for u in said])
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US")
    state = _settle(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US"),
                    lambda r: r["botLocaleStatus"] in ("Built", "Failed"), "the locale build", budget_s=300)
    assert state["botLocaleStatus"] == "Built", f"the locale build ended {state['botLocaleStatus']!r}: {state.get('failureReasons')!r}"
    return bot_id


def _drop_bot(lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    _wait_gone(lambda: lex.describe_bot(botId=bot_id), "ResourceNotFoundException", "bot")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A test execution aimed at an alias id the bot never issued is refused naming the bot, alias and
    locale, while the bot's own test alias still resolves.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_StartTestExecution.html
    """
    lex, s3, iam = ctx.client("lexv2-models"), ctx.client("s3"), ctx.client("iam")
    bucket, role_arn = _storage(ctx, s3, iam, CHECK)
    test_set_id, _ = _ready_test_set(ctx, lex, bucket, role_arn, CHECK)
    bot_id = _built_bot(ctx, lex, role_arn, CHECK)
    stray_alias = ("QA" + ctx.unique_name("a")[-8:]).upper()
    assert _TEN.fullmatch(stray_alias), f"the unused alias id {stray_alias!r} is not ten alphanumerics"

    own = lex.describe_bot_alias(botId=bot_id, botAliasId="TSTALIASID")
    assert (own["botAliasId"], own["botVersion"]) == ("TSTALIASID", "DRAFT"), (
        f"the bot's test alias reads id {own['botAliasId']!r} on version {own.get('botVersion')!r}"
    )
    code, message = _refusal(lambda: lex.start_test_execution(
        testSetId=test_set_id, apiMode="NonStreaming", testExecutionModality="Text",
        target={"botAliasTarget": {"botId": bot_id, "botAliasId": stray_alias, "localeId": "en_US"}}))
    form = _masked(message, botId=bot_id, botAliasId=stray_alias)
    assert (code, form) == ("ValidationException",
                            "Bot with botId={botId}, botAliasId={botAliasId}, and locale=en_US was not found"), (
        f"an alias id the bot never issued gave code {code!r} and message {form!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
