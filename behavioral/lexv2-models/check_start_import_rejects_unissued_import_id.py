"""start-import-rejects-unissued-import-id."""
from __future__ import annotations

import json
import re
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-import-rejects-unissued-import-id"
GROUP = "import"
SERVICES = ["lexv2-models"]

_LOCALE = "en_US"
_INTENT = "CheckBalance"
_UTTERANCE = "what is my account balance"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_GONE = "ResourceNotFoundException"
_GONE_MSG = "Failed to retrieve resource since it does not exist"
_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _until(ctx, read, settled, what, cap_s=240.0):
    """Read until settled(value) holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    budget_s = min(cap_s, left - 30) if left is not None else cap_s
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _quietly_gone(fn, *codes):
    """Run a delete; only the resource's own not-found code means it was already gone."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _minted(value, what):
    """Assert an id has the model's Id shape: ten alphanumeric characters."""
    assert isinstance(value, str) and _ID.fullmatch(value), (
        f"{what} has length {len(value) if isinstance(value, str) else None}, "
        "expected ten alphanumeric characters"
    )


def _bot_status(lex, bot_id):
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _drop_bot(lex, bot_id) -> None:
    """Delete a bot and wait until DescribeBot no longer finds it, so its role outlives it."""
    deadline = time.monotonic() + 25
    if _bot_status(lex, bot_id) is not None:
        try:
            lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise
    while _bot_status(lex, bot_id) is not None:
        if time.monotonic() > deadline:
            raise AssertionError("a bot still exists 25s after DeleteBot")
        time.sleep(2)


def _paged(call, key, **kw):
    """Every item of a List* answer, following nextToken to the last page."""
    items, token = [], None
    for _ in range(50):
        page = call(**kw, **({"nextToken": token} if token else {}))
        items.extend(page[key])
        token = page.get("nextToken")
        if not token:
            return items
    raise AssertionError(f"{key} still had a nextToken after 50 pages")


def _bots_named(lex, name):
    found = _paged(lex.list_bots, "botSummaries",
                   filters=[{"name": "BotName", "values": [name], "operator": "EQ"}])
    return [b["botId"] for b in found if b["botName"] == name]


def _spec(name, role_arn):
    return {
        "botImportSpecification": {
            "botName": name,
            "roleArn": role_arn,
            "dataPrivacy": {"childDirected": False},
            "idleSessionTTLInSeconds": 300,
            "botTags": {"sim2real": CHECK},
        }
    }


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data", "plane:control")
def run(ctx) -> None:
    """StartImport refuses an import id CreateUploadUrl never issued with ResourceNotFoundException
    and creates no bot, while the same bot import with an issued id and an uploaded export completes.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/import.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-lexv2-imp-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description=f"sim2real {CHECK}",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    source_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexv2-src-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(lex, source_id))
    _minted(source_id, "CreateBot's botId")
    status = _until(ctx, lambda: _bot_status(lex, source_id), lambda s: s != "Creating",
                    "the source bot leaving Creating")
    assert status == "Available", f"source bot settled at {status!r}, expected 'Available'"

    lex.create_bot_locale(botId=source_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.5)
    _until(ctx, lambda: lex.describe_bot_locale(
        botId=source_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s != "Creating", "the locale leaving Creating")
    lex.create_intent(botId=source_id, botVersion="DRAFT", localeId=_LOCALE, intentName=_INTENT,
                      sampleUtterances=[{"utterance": _UTTERANCE}])

    export_id = lex.create_export(
        resourceSpecification={"botExportSpecification": {"botId": source_id,
                                                          "botVersion": "DRAFT"}},
        fileFormat="LexJson",
    )["exportId"]
    ctx.on_cleanup(_quietly_gone(lambda: lex.delete_export(exportId=export_id), _GONE))
    _minted(export_id, "CreateExport's exportId")
    export = _until(ctx, lambda: lex.describe_export(exportId=export_id),
                    lambda d: d["exportStatus"] in ("Completed", "Failed"), "the export settling")
    assert export["exportStatus"] == "Completed", (
        f"export settled at {export['exportStatus']!r}: {export.get('failureReasons')!r}"
    )
    url, headers = ctx.endpoint_route(export["downloadUrl"])
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        archive = r.read()
    assert archive[:4] == b"PK\x03\x04", f"the export served {archive[:4]!r}, not a zip archive"

    target = ctx.unique_name("sim2real-lexv2-dst-")
    unissued = ctx.unique_name("")[:10]
    _minted(unissued, "the unissued import id")
    got = _refusal(lambda: lex.start_import(
        importId=unissued, resourceSpecification=_spec(target, role_arn),
        mergeStrategy="FailOnConflict"))
    assert got == (_GONE, _GONE_MSG), (
        f"StartImport with an unissued import id answered {got!r}"
    )
    assert _bots_named(lex, target) == [], (
        f"the refused import left bot(s) named after its target: {_bots_named(lex, target)!r}"
    )

    issued = lex.create_upload_url()
    import_id = issued["importId"]
    # DeleteImport reports an import that no longer exists as PreconditionFailedException.
    ctx.on_cleanup(_quietly_gone(lambda: lex.delete_import(importId=import_id),
                                 "PreconditionFailedException"))
    _minted(import_id, "CreateUploadUrl's importId")
    put_url, put_headers = ctx.endpoint_route(issued["uploadUrl"])
    upload = urllib.request.Request(put_url, data=archive, method="PUT", headers=put_headers)
    with urllib.request.urlopen(upload, timeout=60) as r:
        assert r.status == 200, f"uploading the archive answered HTTP {r.status}, expected 200"

    started = lex.start_import(importId=import_id, resourceSpecification=_spec(target, role_arn),
                               mergeStrategy="FailOnConflict")
    assert started["importId"] == import_id, (
        f"StartImport answered import id of length {len(started['importId'])}, not the issued one"
    )
    done = _until(ctx, lambda: lex.describe_import(importId=import_id),
                  lambda d: d["importStatus"] in ("Completed", "Failed"), "the import settling")
    imported = done.get("importedResourceId")
    if imported:
        ctx.on_cleanup(lambda bid=imported: _drop_bot(lex, bid))
    assert done["importStatus"] == "Completed", (
        f"import with the issued id settled at {done['importStatus']!r}: "
        f"{done.get('failureReasons')!r}"
    )
    _minted(imported, "the completed bot import's importedResourceId")
    assert _bots_named(lex, target) == [imported], (
        f"bots named after the import target: {_bots_named(lex, target)!r}, expected the imported one"
    )
    _until(ctx, lambda: _bot_status(lex, imported), lambda s: s not in ("Creating", "Importing"),
           "the imported bot settling")
    intents = [i["intentName"] for i in _paged(
        lex.list_intents, "intentSummaries", botId=imported, botVersion="DRAFT", localeId=_LOCALE)]
    assert _INTENT in intents, f"the imported bot's intents are {intents!r}, missing {_INTENT!r}"

    for bid in (imported, source_id):
        lex.delete_bot(botId=bid, skipResourceInUseCheck=True)
    for bid in (imported, source_id):
        _until(ctx, lambda b=bid: _bot_status(lex, b) is None, bool,
               "DescribeBot no longer finding a deleted bot")
    for bid, what in ((imported, "imported"), (source_id, "source")):
        gone = _refusal(lambda b=bid: lex.describe_bot(botId=b))
        assert gone == (_GONE, _GONE_MSG), f"DescribeBot of the deleted {what} bot answered {gone!r}"
    dead = _refusal(lambda: lex.create_bot_locale(
        botId=imported, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.5))
    assert dead == ("PreconditionFailedException",
                    "Failed to retrieve parent resource since it does not exist"), (
        f"CreateBotLocale on the deleted imported bot answered {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
