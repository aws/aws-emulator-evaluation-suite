"""custom-vocabulary-export-rejects-csv-and-serves-tsv."""
from __future__ import annotations

import csv
import io
import json
import re
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'custom-vocabulary-export-rejects-csv-and-serves-tsv'
GROUP = 'export'
SERVICES = ['lexv2-models']

_LOCALE = "en_US"
_BOT_ID = re.compile(r"[0-9A-Z]{10}")
_JOB_ID = re.compile(r"[0-9a-zA-Z]{10}")
_ITEMS = {"tagliatelle": 3, "gnocchi": 2, "farfalle": 1}
_LEX_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, label: str, budget_s: float):
    """Poll ``read`` until ``done`` holds; raise with the last value when the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _bot_status(lex, bot_id: str) -> str:
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "<gone>"
        raise


def _delete_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot once no create is in flight, then wait until it is gone."""
    state = _until(lambda: _bot_status(lex, bot_id), lambda s: s != "Creating",
                   "bot leaving Creating", budget_s)
    if state == "<gone>":
        return
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    _until(lambda: _bot_status(lex, bot_id), lambda s: s == "<gone>", "bot deletion", budget_s)


def _vocabulary_status(lex, bot_id: str) -> str:
    try:
        return lex.describe_custom_vocabulary_metadata(
            botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["customVocabularyStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "<absent>"
        raise


def _add_vocabulary(archive: bytes) -> bytes:
    """The bot archive rewritten with a CustomVocabulary.json placed in its en_US locale folder."""
    with zipfile.ZipFile(io.BytesIO(archive)) as src:
        entries = {n: src.read(n) for n in src.namelist()}
    folders = [n[: -len("/BotLocale.json")] for n in entries
               if n.endswith(f"/BotLocales/{_LOCALE}/BotLocale.json")]
    assert len(folders) == 1, f"the bot archive has locale folders {folders!r}, expected one"
    items = [{"phrase": p, "weight": w} for p, w in _ITEMS.items()]
    entries[f"{folders[0]}/CustomVocabulary/CustomVocabulary.json"] = json.dumps(
        {"customVocabularyItems": items}).encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for name, data in entries.items():
            dst.writestr(name, data)
    return out.getvalue()


def _forget_import(lex, import_id: str, budget_s: float) -> None:
    """Delete the import record once the import has stopped running."""
    try:
        _until(lambda: lex.describe_import(importId=import_id)["importStatus"],
               lambda s: s in ("Completed", "Failed"), "import settling", budget_s)
        lex.delete_import(importId=import_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(call):
    """The (code, message) ``call`` is refused with; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _exports_of(lex, bot_id: str) -> list:
    """(exportId, fileFormat) of every custom vocabulary export ListExports serves for the bot."""
    found, token = [], None
    while True:
        page = lex.list_exports(botId=bot_id, botVersion="DRAFT",
                                **({"nextToken": token} if token else {}))
        found.extend((e["exportId"], e["fileFormat"]) for e in page["exportSummaries"]
                     if "customVocabularyExportSpecification" in e["resourceSpecification"])
        token = page.get("nextToken")
        if not token:
            return sorted(found)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateExport refuses a custom vocabulary export in CSV with ValidationException and exports
    nothing, while a TSV export keeps its specification and serves exactly the listed items.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_CreateExport.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    left = ctx.time_left()
    wait_s = 180.0 if left is None else max(30.0, min(180.0, left / 5))

    role = ctx.unique_name("sim2real-lexvcsv-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LEX_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_name = ctx.unique_name("sim2real-lexvcsv-")
    bot_id = None
    for attempt in range(8):  # Lex can refuse a role IAM created moments ago
        try:
            bot_id = lex.create_bot(
                botName=bot_name, roleArn=role_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda b=bot_id: _delete_bot(lex, b, wait_s))
    assert _BOT_ID.fullmatch(bot_id), f"CreateBot minted a bot id of unexpected shape ({len(bot_id)} chars)"
    state = _until(lambda: _bot_status(lex, bot_id), lambda s: s != "Creating", "bot creation", wait_s)
    assert state == "Available", f"the bot settled at {state!r}"

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                           localeId=_LOCALE)["botLocaleStatus"],
           lambda s: s != "Creating", "locale creation", wait_s)

    lex.create_intent(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName="OrderPasta",
                      sampleUtterances=[{"utterance": "a plate of pasta please"}])

    # A vocabulary has no create call: it arrives through an import that carries one.
    whole = {"botExportSpecification": {"botId": bot_id, "botVersion": "DRAFT"}}
    seed_id = lex.create_export(resourceSpecification=whole, fileFormat="LexJson")["exportId"]
    ctx.on_cleanup(_teardown(lambda e=seed_id: lex.delete_export(exportId=e),
                             "ResourceNotFoundException"))
    assert _JOB_ID.fullmatch(seed_id), f"CreateExport minted an export id of unexpected shape ({len(seed_id)} chars)"
    seed = _until(lambda: lex.describe_export(exportId=seed_id),
                  lambda d: d["exportStatus"] in ("Completed", "Failed"), "bot export", 2 * wait_s)
    assert seed["exportStatus"] == "Completed", f"the bot export ended {seed['exportStatus']!r}"
    url, headers = ctx.endpoint_route(seed["downloadUrl"])
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as rsp:
        bundle = _add_vocabulary(rsp.read())

    upload = lex.create_upload_url()
    import_id = upload["importId"]
    assert _JOB_ID.fullmatch(import_id), f"CreateUploadUrl minted an import id of unexpected shape ({len(import_id)} chars)"
    url, headers = ctx.endpoint_route(upload["uploadUrl"])
    put = urllib.request.Request(url, data=bundle, method="PUT", headers=headers)
    with urllib.request.urlopen(put, timeout=60) as rsp:
        assert rsp.status == 200, f"uploading the archive answered HTTP {rsp.status}"
    lex.start_import(importId=import_id, mergeStrategy="Overwrite", resourceSpecification={
        "botImportSpecification": {"botName": bot_name, "roleArn": role_arn,
                                   "dataPrivacy": {"childDirected": False},
                                   "idleSessionTTLInSeconds": 300}})
    ctx.on_cleanup(lambda i=import_id: _forget_import(lex, i, wait_s))
    job = _until(lambda: lex.describe_import(importId=import_id),
                 lambda d: d["importStatus"] in ("Completed", "Failed"), "import", 2 * wait_s)
    assert job["importStatus"] == "Completed", (
        f"the import ended {job['importStatus']!r}: {job.get('failureReasons')!r}"
    )
    assert job["importedResourceId"] == bot_id, "the overwrite import landed on a different bot"

    vocab = _until(lambda: _vocabulary_status(lex, bot_id),
                   lambda s: s not in ("<absent>", "Creating", "Importing"),
                   "custom vocabulary", wait_s)
    assert vocab == "Ready", f"the custom vocabulary settled at {vocab!r}"

    spec = {"customVocabularyExportSpecification": {
        "botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}}
    refused = _refusal(lambda: lex.create_export(resourceSpecification=spec, fileFormat="CSV"))
    assert refused == ("ValidationException", "Export format CSV is not supported for "
                       "CustomVocabularyExportSpecification export specification."), (
        f"a CSV custom vocabulary export answered {refused!r}"
    )
    vocab_exports = _exports_of(lex, bot_id)
    assert vocab_exports == [], f"the refused CSV request left exports {vocab_exports!r}"

    export_id = lex.create_export(resourceSpecification=spec, fileFormat="TSV")["exportId"]
    ctx.on_cleanup(_teardown(lambda e=export_id: lex.delete_export(exportId=e),
                             "ResourceNotFoundException"))
    assert _JOB_ID.fullmatch(export_id), f"CreateExport minted an export id of unexpected shape ({len(export_id)} chars)"
    done = _until(lambda: lex.describe_export(exportId=export_id),
                  lambda d: d["exportStatus"] in ("Completed", "Failed"), "export", 2 * wait_s)
    assert done["exportStatus"] == "Completed", (
        f"the export ended {done['exportStatus']!r}: {done.get('failureReasons')!r}"
    )
    assert (done["resourceSpecification"], done["fileFormat"]) == (spec, "TSV"), (
        f"DescribeExport serves {done['resourceSpecification']!r} / {done['fileFormat']!r}; "
        f"CreateExport set {spec!r} / 'TSV'"
    )
    vocab_exports = _exports_of(lex, bot_id)
    assert vocab_exports == [(export_id, "TSV")], (
        f"ListExports serves vocabulary exports {vocab_exports!r}, expected only the TSV one"
    )

    url, headers = ctx.endpoint_route(done["downloadUrl"])
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as rsp:
        assert rsp.status == 200, f"the export download answered HTTP {rsp.status}"
        payload = rsp.read()
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        names = [n for n in archive.namelist() if not n.endswith("/")]
        sheets = [n for n in names if n.lower().endswith(".tsv")]
        assert len(sheets) == 1, f"the archive holds {names!r}, expected exactly one TSV file"
        text = archive.read(sheets[0]).decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(text), delimiter="\t"))
    assert rows and "phrase" in rows[0] and "weight" in rows[0], (
        f"the TSV header is {list(rows[0]) if rows else []!r}, expected phrase and weight columns"
    )
    exported = {r["phrase"]: int(r["weight"]) for r in rows}
    assert exported == _ITEMS, f"the exported TSV serves {exported!r}, expected {_ITEMS!r}"

    listed, token = {}, None
    while True:
        page = lex.list_custom_vocabulary_items(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                                                **({"nextToken": token} if token else {}))
        listed.update({i["phrase"]: i.get("weight") for i in page["customVocabularyItems"]})
        token = page.get("nextToken")
        if not token:
            break
    assert listed == exported, f"the locale lists {listed!r} but the export serves {exported!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
