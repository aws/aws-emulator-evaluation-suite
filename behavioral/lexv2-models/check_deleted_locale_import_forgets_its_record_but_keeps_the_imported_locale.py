"""deleted-locale-import-forgets-its-record-but-keeps-the-imported-locale."""
from __future__ import annotations

import json
import re
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-locale-import-forgets-its-record-but-keeps-the-imported-locale"
GROUP = "import"
SERVICES = ["lexv2-models"]

_LOCALE = "en_US"
_INTENT = "BookTable"
_UTTERANCE = "reserve a table for two"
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


def _new_bot(ctx, lex, role_arn, prefix):
    bot_id = lex.create_bot(
        botName=ctx.unique_name(prefix), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda bid=bot_id: _drop_bot(lex, bid))
    _minted(bot_id, "CreateBot's botId")
    status = _until(ctx, lambda: _bot_status(lex, bot_id), lambda s: s != "Creating",
                    "a new bot leaving Creating")
    assert status == "Available", f"a new bot settled at {status!r}, expected 'Available'"
    return bot_id


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "concern:data-plane", "dp:endpoint", "plane:data", "plane:control")
def run(ctx) -> None:
    """A locale archive imported into another bot adds that locale with its intent; DeleteImport then
    removes the import record while the imported locale and intent stay.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/import.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-lexv2-loc-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description=f"sim2real {CHECK}",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    source_id = _new_bot(ctx, lex, role_arn, "sim2real-lexv2-from-")
    lex.create_bot_locale(botId=source_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.6)
    _until(ctx, lambda: lex.describe_bot_locale(
        botId=source_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s != "Creating", "the source locale leaving Creating")
    lex.create_intent(botId=source_id, botVersion="DRAFT", localeId=_LOCALE, intentName=_INTENT,
                      sampleUtterances=[{"utterance": _UTTERANCE}])

    export_id = lex.create_export(
        resourceSpecification={"botLocaleExportSpecification": {
            "botId": source_id, "botVersion": "DRAFT", "localeId": _LOCALE}},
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

    target_id = _new_bot(ctx, lex, role_arn, "sim2real-lexv2-into-")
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

    lex.start_import(
        importId=import_id,
        resourceSpecification={"botLocaleImportSpecification": {
            "botId": target_id, "botVersion": "DRAFT", "localeId": _LOCALE,
            "nluIntentConfidenceThreshold": 0.6}},
        mergeStrategy="FailOnConflict",
    )
    done = _until(ctx, lambda: lex.describe_import(importId=import_id),
                  lambda d: d["importStatus"] in ("Completed", "Failed"), "the import settling")
    assert done["importStatus"] == "Completed", (
        f"the locale import settled at {done['importStatus']!r}: {done.get('failureReasons')!r}"
    )
    assert done["importedResourceId"] == _LOCALE, (
        f"a locale import reports importedResourceId {done['importedResourceId']!r}, "
        f"expected the locale {_LOCALE!r}"
    )
    into = done["resourceSpecification"]["botLocaleImportSpecification"]["botId"]
    assert into == target_id, "the import's resourceSpecification names a bot other than the target"
    listed = [i["importId"] for i in _paged(lex.list_imports, "importSummaries",
                                            botId=target_id, botVersion="DRAFT")]
    assert listed == [import_id], f"ListImports for the target bot lists {len(listed)} import(s)"

    lex.delete_import(importId=import_id)
    _until(ctx, lambda: _import_gone(lex, import_id), bool,
           "DescribeImport no longer finding the deleted import")
    gone = _refusal(lambda: lex.describe_import(importId=import_id))
    assert gone == (_GONE, "Failed to retrieve resource since it does not exist"), (
        f"DescribeImport of the deleted import answered {gone!r}"
    )
    code, message = _refusal(lambda: lex.delete_import(importId=import_id))
    assert code == "PreconditionFailedException" and re.fullmatch(
        r"Import with id [0-9a-zA-Z]{10} in the request path does not exist\.", message), (
        f"a second DeleteImport of the deleted import answered {code!r}: {message!r}"
    )
    after = [i["importId"] for i in _paged(lex.list_imports, "importSummaries",
                                           botId=target_id, botVersion="DRAFT")]
    assert import_id not in after, "ListImports still lists the deleted import"

    locale = lex.describe_bot_locale(botId=target_id, botVersion="DRAFT", localeId=_LOCALE)
    assert locale["nluIntentConfidenceThreshold"] == 0.6, (
        f"the imported locale's threshold is {locale['nluIntentConfidenceThreshold']!r}, expected 0.6"
    )
    intents = [i["intentName"] for i in _paged(
        lex.list_intents, "intentSummaries", botId=target_id, botVersion="DRAFT", localeId=_LOCALE)]
    assert _INTENT in intents, f"after DeleteImport the target bot's intents are {intents!r}"

    for bid in (target_id, source_id):
        lex.delete_bot(botId=bid, skipResourceInUseCheck=True)
    for bid in (target_id, source_id):
        _until(ctx, lambda b=bid: _bot_status(lex, b) is None, bool,
               "DescribeBot no longer finding a deleted bot")
    gone = _refusal(lambda: lex.describe_bot(botId=source_id))
    assert gone == (_GONE, "Failed to retrieve resource since it does not exist"), (
        f"DescribeBot of the deleted source bot answered {gone!r}"
    )


def _import_gone(lex, import_id) -> bool:
    try:
        lex.describe_import(importId=import_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return True
        raise
    return False


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
