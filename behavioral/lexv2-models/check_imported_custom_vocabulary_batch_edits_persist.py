"""imported-custom-vocabulary-batch-edits-persist."""
from __future__ import annotations

import io
import json
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imported-custom-vocabulary-batch-edits-persist"
GROUP = "custom-vocabulary"
SERVICES = ["lexv2-models"]

LOCALE = "en_US"
SEEDED = {"ramen": 3, "orzo": 1}
ASSUME_BY_LEX = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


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


def _until(read, ok, budget_s: float, label: str):
    """Read until ``ok(value)`` holds; at the deadline fail quoting ``label`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s}s, last read {value!r}")
        time.sleep(2)


def _gone(read, budget_s: float, label: str) -> None:
    """Read until the resource answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            value = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still present after {budget_s}s, last read {value!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _remove_bot(lex, bot_id: str) -> None:
    try:
        _until(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
               lambda s: s in ("Available", "Failed", "Inactive"), 120, "bot settles")
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(lambda: lex.describe_bot(botId=bot_id), 120, "bot deletion")


def _remove_import(lex, import_id: str) -> None:
    """Delete what the import produced once it has settled, then the import itself."""
    try:
        job = _until(lambda: lex.describe_import(importId=import_id),
                     lambda d: d["importStatus"] in ("Completed", "Failed"), 240, "import settles")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if job.get("importedResourceId"):
        _remove_bot(lex, job["importedResourceId"])
    _teardown(lambda: lex.delete_import(importId=import_id), "ResourceNotFoundException")()


def _vocabulary(lex, bot_id: str) -> dict[str, dict]:
    """Every item of the bot's DRAFT en_US vocabulary, keyed by phrase."""
    items, token = {}, None
    while True:
        kwargs = {"botId": bot_id, "botVersion": "DRAFT", "localeId": LOCALE, "maxResults": 10}
        if token:
            kwargs["nextToken"] = token
        page = lex.list_custom_vocabulary_items(**kwargs)
        for item in page["customVocabularyItems"]:
            items[item["phrase"]] = item
        token = page.get("nextToken")
        if not token:
            return items


def _with_vocabulary(archive: bytes) -> bytes:
    """The exported bot archive with a custom vocabulary file added beside its en_US locale."""
    source = zipfile.ZipFile(io.BytesIO(archive))
    locale_files = [n for n in source.namelist()
                    if n.endswith(f"/BotLocales/{LOCALE}/BotLocale.json")]
    assert len(locale_files) == 1, f"the export holds locale files {source.namelist()!r}"
    folder = locale_files[0].rsplit("/", 1)[0]
    vocab = {"customVocabularyItems": [{"phrase": p, "weight": w} for p, w in SEEDED.items()]}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as target:
        for name in source.namelist():
            target.writestr(name, source.read(name))
        target.writestr(f"{folder}/CustomVocabulary/CustomVocabulary.json", json.dumps(vocab))
    return out.getvalue()


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A custom vocabulary carried in an imported bot archive is listed with its weights, and
    batch create, update and delete edits to it persist until the vocabulary is deleted.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/vocab.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-lxvoc-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=ASSUME_BY_LEX,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # Lex can refuse a role for a short while after IAM creates it.
    for attempt in range(8):
        try:
            source_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-behav-lxvsrc-"), roleArn=role_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=120,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda: _remove_bot(lex, source_id))
    _until(lambda: lex.describe_bot(botId=source_id)["botStatus"], lambda s: s == "Available",
           120, "source bot available")
    lex.create_bot_locale(botId=source_id, botVersion="DRAFT", localeId=LOCALE,
                          nluIntentConfidenceThreshold=0.5)
    _until(lambda: lex.describe_bot_locale(botId=source_id, botVersion="DRAFT",
                                           localeId=LOCALE)["botLocaleStatus"],
           lambda s: s == "NotBuilt", 120, "source locale created")
    lex.create_intent(botId=source_id, botVersion="DRAFT", localeId=LOCALE,
                      intentName="OrderNoodles",
                      sampleUtterances=[{"utterance": "I would like some noodles"}])

    export_id = lex.create_export(
        resourceSpecification={"botExportSpecification": {"botId": source_id,
                                                          "botVersion": "DRAFT"}},
        fileFormat="LexJson",
    )["exportId"]
    ctx.on_cleanup(_teardown(lambda: lex.delete_export(exportId=export_id),
                             "ResourceNotFoundException"))
    export = _until(lambda: lex.describe_export(exportId=export_id),
                    lambda d: d["exportStatus"] in ("Completed", "Failed"), 180, "export settles")
    assert export["exportStatus"] == "Completed", f"export settled as {export!r}"
    url, headers = ctx.endpoint_route(export["downloadUrl"])
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as rsp:
        archive = _with_vocabulary(rsp.read())

    upload = lex.create_upload_url()
    import_id = upload["importId"]
    url, headers = ctx.endpoint_route(upload["uploadUrl"])
    with urllib.request.urlopen(urllib.request.Request(url, data=archive, method="PUT",
                                                       headers=headers), timeout=60) as rsp:
        assert rsp.status == 200, f"the archive upload answered HTTP {rsp.status}"

    ctx.on_cleanup(lambda: _remove_import(lex, import_id))
    lex.start_import(
        importId=import_id, mergeStrategy="FailOnConflict",
        resourceSpecification={"botImportSpecification": {
            "botName": ctx.unique_name("sim2real-behav-lxvdst-"), "roleArn": role_arn,
            "dataPrivacy": {"childDirected": False}, "idleSessionTTLInSeconds": 120,
            "botTags": {"sim2real": CHECK},
        }},
    )
    job = _until(lambda: lex.describe_import(importId=import_id),
                 lambda d: d["importStatus"] in ("Completed", "Failed"), 240, "import settles")
    assert job["importStatus"] == "Completed", f"the import settled as {job!r}"
    bot_id = job["importedResourceId"]

    meta = _until(lambda: lex.describe_custom_vocabulary_metadata(
        botId=bot_id, botVersion="DRAFT", localeId=LOCALE),
        lambda d: d["customVocabularyStatus"] == "Ready", 180, "vocabulary ready")
    assert meta["botId"] == bot_id, f"the vocabulary metadata names bot {meta['botId']!r}"

    imported = _vocabulary(lex, bot_id)
    assert {p: i.get("weight") for p, i in imported.items()} == SEEDED, (
        f"the imported vocabulary lists {imported!r}, expected phrases and weights {SEEDED!r}"
    )

    created = lex.batch_create_custom_vocabulary_item(
        botId=bot_id, botVersion="DRAFT", localeId=LOCALE,
        customVocabularyItemList=[{"phrase": "udon", "weight": 2, "displayAs": "Udon"}],
    )
    assert created["errors"] == [], f"batch create reported errors {created['errors']!r}"
    updated = lex.batch_update_custom_vocabulary_item(
        botId=bot_id, botVersion="DRAFT", localeId=LOCALE,
        customVocabularyItemList=[{"itemId": imported["ramen"]["itemId"], "phrase": "ramen",
                                   "weight": 0, "displayAs": "Ramen"}],
    )
    assert updated["errors"] == [], f"batch update reported errors {updated['errors']!r}"
    deleted = lex.batch_delete_custom_vocabulary_item(
        botId=bot_id, botVersion="DRAFT", localeId=LOCALE,
        customVocabularyItemList=[{"itemId": imported["orzo"]["itemId"]}],
    )
    assert deleted["errors"] == [], f"batch delete reported errors {deleted['errors']!r}"

    want = {"ramen": (0, "Ramen"), "udon": (2, "Udon")}
    edited = _until(
        lambda: {p: (i.get("weight"), i.get("displayAs")) for p, i in _vocabulary(lex, bot_id).items()},
        lambda v: v == want, 60, "batch edits listed")
    assert edited == want, f"the vocabulary after the edits lists {edited!r}"
    assert _vocabulary(lex, bot_id)["ramen"]["itemId"] == imported["ramen"]["itemId"], (
        "updating an item changed its item id"
    )

    lex.delete_custom_vocabulary(botId=bot_id, botVersion="DRAFT", localeId=LOCALE)
    _gone(lambda: lex.describe_custom_vocabulary_metadata(
        botId=bot_id, botVersion="DRAFT", localeId=LOCALE), 120, "vocabulary deletion")
    got = _refusal(lambda: lex.list_custom_vocabulary_items(botId=bot_id, botVersion="DRAFT",
                                                         localeId=LOCALE))
    assert got == ("ResourceNotFoundException",
                   "Failed to retrieve resource since it does not exist"), (
        f"listing a deleted vocabulary gave {got!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
