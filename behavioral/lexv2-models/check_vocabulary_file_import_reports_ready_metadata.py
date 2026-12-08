"""vocabulary-file-import-reports-ready-metadata."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vocabulary-file-import-reports-ready-metadata"
GROUP = "custom-vocabulary"
SERVICES = ["lexv2-models"]

LOCALE = "en_GB"
LEX_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
# The model's Id shape: exactly ten letters and digits.
ID_FORM = re.compile(r"[0-9a-zA-Z]{10}")
# Tab-separated, header row first; a row may leave its weight and displayAs out.
VOCABULARY_TSV = (
    "phrase\tweight\tdisplayAs\n"
    "kombucha\t3\n"
    "gnocchi\t2\tGnocchi\n"
    "farro\n"
)
EXPECTED_ITEMS = {"kombucha": (3, None), "gnocchi": (2, "Gnocchi"), "farro": (None, None)}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, floor_s: float = 30.0):
    """Poll ``read`` until ``done(value)``; the deadline comes from the check's remaining time."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 60)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: never reached, last read {value!r}")
        time.sleep(2)


def _refusal_once_gone(ctx, read, what: str) -> tuple[str, str]:
    """Repeat ``read`` while it still answers; return the ``(code, message)`` it is refused with."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60)
    while True:
        try:
            answer = read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still answered {answer!r}")
        time.sleep(2)


def _drop_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot and wait until it no longer describes, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + max(60.0, ctx.time_left() - 10)
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the bot still describes after its deletion")
        time.sleep(2)


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("CustomVocabulary.tsv", VOCABULARY_TSV)
    return buf.getvalue()


def _items(lex, bot_id: str) -> dict[str, tuple]:
    """Every vocabulary item of the locale as ``phrase -> (weight, displayAs)``."""
    found, token = {}, None
    while True:
        kwargs = {"botId": bot_id, "botVersion": "DRAFT", "localeId": LOCALE, "maxResults": 10}
        if token:
            kwargs["nextToken"] = token
        page = lex.list_custom_vocabulary_items(**kwargs)
        for item in page["customVocabularyItems"]:
            found[item["phrase"]] = (item.get("weight"), item.get("displayAs"))
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A vocabulary file imported into one bot locale reports Ready metadata naming that bot,
    version and locale, lists its phrases with their weights, and is gone once deleted.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/vocab.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DescribeCustomVocabularyMetadata.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-lxvfile-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=LEX_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # A role IAM has just created can be refused by Lex until it propagates.
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-behav-lxvfile-"), roleArn=role_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda: _drop_bot(ctx, lex, bot_id))
    assert ID_FORM.fullmatch(bot_id), (
        f"CreateBot returned a botId of length {len(bot_id)} that is not ten letters and digits"
    )
    _wait_for(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
              lambda s: s == "Available", "bot available")
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _wait_for(ctx, lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                                   localeId=LOCALE)["botLocaleStatus"],
              lambda s: s == "NotBuilt", "locale created")

    upload = lex.create_upload_url()
    import_id = upload["importId"]
    assert ID_FORM.fullmatch(import_id), (
        f"CreateUploadUrl returned an importId of length {len(import_id)} that is not ten "
        "letters and digits"
    )
    url, headers = ctx.endpoint_route(upload["uploadUrl"])
    request = urllib.request.Request(url, data=_archive(), method="PUT", headers=headers)
    with urllib.request.urlopen(request, timeout=60) as rsp:
        assert rsp.status == 200, f"uploading the vocabulary archive answered HTTP {rsp.status}"

    spec = {"botId": bot_id, "botVersion": "DRAFT", "localeId": LOCALE}
    lex.start_import(importId=import_id, mergeStrategy="Overwrite",
                     resourceSpecification={"customVocabularyImportSpecification": spec})
    ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=import_id),
                             "ResourceNotFoundException"))
    job = _wait_for(ctx, lambda: lex.describe_import(importId=import_id),
                    lambda d: d["importStatus"] in ("Completed", "Failed"), "import settled")
    assert job["importStatus"] == "Completed", f"the vocabulary import settled as {job!r}"
    assert job["resourceSpecification"].get("customVocabularyImportSpecification") == spec, (
        f"the import describes its target as {job['resourceSpecification']!r}"
    )

    meta = _wait_for(ctx, lambda: lex.describe_custom_vocabulary_metadata(
        botId=bot_id, botVersion="DRAFT", localeId=LOCALE),
        lambda d: d["customVocabularyStatus"] == "Ready", "vocabulary ready")
    named = (meta["botId"], meta["botVersion"], meta["localeId"])
    assert named == (bot_id, "DRAFT", LOCALE), (
        f"the metadata names bot, version and locale {named[1:]!r} (bot id matches: "
        f"{named[0] == bot_id})"
    )
    created, updated = meta["creationDateTime"], meta["lastUpdatedDateTime"]
    assert isinstance(created, datetime.datetime) and isinstance(updated, datetime.datetime), (
        f"the metadata timestamps are {created!r} and {updated!r}"
    )
    assert created <= updated, f"the vocabulary was last updated {updated!r} before {created!r}"

    listed = _items(lex, bot_id)
    assert listed == EXPECTED_ITEMS, (
        f"the imported vocabulary lists {listed!r}, expected {EXPECTED_ITEMS!r}"
    )

    lex.delete_custom_vocabulary(botId=bot_id, botVersion="DRAFT", localeId=LOCALE)
    gone = _refusal_once_gone(ctx, lambda: lex.describe_custom_vocabulary_metadata(
        botId=bot_id, botVersion="DRAFT", localeId=LOCALE), "vocabulary deleted")
    assert gone == ("ResourceNotFoundException",
                    "Failed to retrieve resource since it does not exist"), (
        f"describing the deleted vocabulary gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
