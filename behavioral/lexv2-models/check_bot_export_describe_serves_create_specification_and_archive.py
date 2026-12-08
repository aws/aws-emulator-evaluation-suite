"""bot-export-describe-serves-create-specification-and-archive."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-export-describe-serves-create-specification-and-archive"
GROUP = "export"
SERVICES = ["lexv2-models"]

_LOC = "en_US"
_ID = re.compile(r"^[0-9A-Z]{10}$")
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_GONE = ("ResourceNotFoundException",)
_BUSY = ("Creating", "Updating", "Versioning", "Importing", "Deleting")


def _budget(ctx, cap: float) -> float:
    """A wait bounded by the runner's remaining time when it reports one."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _settle(read, done, what: str, budget_s: float):
    """Read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _quiet(undo, *gone: str):
    """A teardown that ignores only the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _remove_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot once it is idle and wait until DescribeBot no longer finds it."""
    deadline = time.monotonic() + _budget(ctx, 50.0)
    sent = False
    while time.monotonic() < deadline:
        try:
            status = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        if not sent and status not in _BUSY:
            lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
            sent = True
        time.sleep(2)
    raise AssertionError(f"bot still present after its delete; sent={sent}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """DescribeExport and ListExports serve the whole-bot resourceSpecification and fileFormat
    CreateExport set, and the archive's manifest, Bot.json, BotLocale.json and Intent.json
    serve the bot, locale threshold and sample utterance the check created.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-lexexp-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real lex bot export", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_name = ctx.unique_name("sim2real-expbot-")
    bot_id = lex.create_bot(
        botName=bot_name, roleArn=role_arn, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=420, botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _remove_bot(ctx, lex, bot_id))
    assert _ID.match(bot_id), f"CreateBot returned botId {bot_id!r}, not 10 upper alphanumerics"
    state = _settle(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                    lambda s: s != "Creating", "the bot leaving Creating", _budget(ctx, 120.0))
    assert state == "Available", f"the new bot settled at {state!r}, expected 'Available'"

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOC,
                          nluIntentConfidenceThreshold=0.55)
    _settle(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                            localeId=_LOC)["botLocaleStatus"],
            lambda s: s != "Creating", "the locale leaving Creating", _budget(ctx, 120.0))
    lex.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOC, intentName="ReturnItem",
        sampleUtterances=[{"utterance": "I want to return an item"}],
    )

    spec = {"botExportSpecification": {"botId": bot_id, "botVersion": "DRAFT"}}
    made = lex.create_export(resourceSpecification=spec, fileFormat="LexJson")
    export_id = made["exportId"]
    ctx.on_cleanup(_quiet(lambda: lex.delete_export(exportId=export_id), *_GONE))
    assert _ID.match(export_id), f"CreateExport returned exportId {export_id!r}"
    assert (made["resourceSpecification"], made["fileFormat"]) == (spec, "LexJson"), (
        f"CreateExport echoed {made['resourceSpecification']!r} / {made['fileFormat']!r}"
    )
    assert made["exportStatus"] in ("InProgress", "Completed"), (
        f"CreateExport answered status {made['exportStatus']!r}"
    )

    done = _settle(lambda: lex.describe_export(exportId=export_id),
                   lambda d: d["exportStatus"] != "InProgress", "the export finishing",
                   _budget(ctx, 180.0))
    assert done["exportStatus"] == "Completed", (
        f"the export ended {done['exportStatus']!r}: {done.get('failureReasons')!r}"
    )
    assert (done["resourceSpecification"], done["fileFormat"]) == (spec, "LexJson"), (
        f"DescribeExport serves {done['resourceSpecification']!r} / {done['fileFormat']!r}; "
        "CreateExport set the whole DRAFT bot as LexJson"
    )

    rows, paging = {}, {}
    while True:
        page = lex.list_exports(botId=bot_id, botVersion="DRAFT", maxResults=10, **paging)
        rows.update({e["exportId"]: e for e in page["exportSummaries"]})
        if not page.get("nextToken"):
            break
        paging = {"nextToken": page["nextToken"]}
    assert export_id in rows, f"ListExports for the bot lists {len(rows)} export(s), not this one"
    row = rows[export_id]
    assert (row["resourceSpecification"], row["fileFormat"], row["exportStatus"]) == (
        spec, "LexJson", "Completed"
    ), f"ListExports summarises the export as {row!r}"

    reply = requests.get(ctx.endpoint_url(done["downloadUrl"]), verify=ctx.http_verify,
                         timeout=60)
    assert reply.status_code == 200, f"the export download answered HTTP {reply.status_code}"
    archive = zipfile.ZipFile(io.BytesIO(reply.content))
    entries = archive.namelist()
    manifests = [e for e in entries if e.lower() == "manifest.json"]
    assert len(manifests) == 1, f"the archive root holds {len(manifests)} manifest file(s)"
    manifest = json.loads(archive.read(manifests[0]))
    meta = manifest.get("metaData", {})
    assert (meta.get("fileFormat"), meta.get("resourceType")) == ("LexJson", "BOT"), (
        f"the manifest (top-level keys {sorted(manifest)!r}) describes fileFormat "
        f"{meta.get('fileFormat')!r} and resourceType {meta.get('resourceType')!r}; "
        "the export was a whole bot as LexJson"
    )

    bot_doc_path = f"{bot_name}/Bot.json"
    assert bot_doc_path in entries, f"the archive has no Bot.json for the bot; entries {entries!r}"
    bot_doc = json.loads(archive.read(bot_doc_path))
    assert (bot_doc.get("name"), bot_doc.get("idleSessionTTLInSeconds")) == (bot_name, 420), (
        f"Bot.json carries idle TTL {bot_doc.get('idleSessionTTLInSeconds')!r} and a name equal "
        f"to the bot's: {bot_doc.get('name') == bot_name}"
    )

    locale_path = f"{bot_name}/BotLocales/{_LOC}/BotLocale.json"
    assert locale_path in entries, f"the archive has no BotLocale.json for {_LOC}"
    locale_doc = json.loads(archive.read(locale_path))
    assert (locale_doc.get("identifier"), locale_doc.get("nluConfidenceThreshold")) == (
        _LOC, 0.55
    ), (
        f"BotLocale.json serves identifier {locale_doc.get('identifier')!r} and confidence "
        f"threshold {locale_doc.get('nluConfidenceThreshold')!r}; keys {sorted(locale_doc)!r}"
    )

    intent_path = f"{bot_name}/BotLocales/{_LOC}/Intents/ReturnItem/Intent.json"
    assert intent_path in entries, (
        f"a whole-bot export lacks the locale's ReturnItem intent; entries {entries!r}"
    )
    intent_doc = json.loads(archive.read(intent_path))
    said = [u.get("utterance") for u in intent_doc.get("sampleUtterances") or []]
    assert (intent_doc.get("name"), said) == ("ReturnItem", ["I want to return an item"]), (
        f"Intent.json serves name {intent_doc.get('name')!r} and utterances {said!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
