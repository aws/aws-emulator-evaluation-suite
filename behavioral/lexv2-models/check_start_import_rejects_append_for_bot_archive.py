"""start-import-rejects-append-for-bot-archive."""
from __future__ import annotations

import json
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-import-rejects-append-for-bot-archive"
GROUP = "import"
SERVICES = ["lexv2-models"]

LOCALE = "en_US"
INTENT = "CheckBalance"
PHRASES = ["what is my balance", "how much money do I have"]
LEX_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
SETTLED_IMPORT = ("Completed", "Failed")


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


def _poll(read, settled, budget_s: float, what: str):
    """Re-read until ``settled(value)``; fail naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-lximp-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=LEX_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _drop_bot(lex, bot_id: str) -> None:
    """Delete a bot once it is out of a transitional state, then wait until it is gone."""
    try:
        _poll(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
              lambda s: s not in ("Creating", "Updating", "Versioning", "Importing"),
              120, "the bot before deletion")
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
        _poll(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
              lambda s: False, 120, "the bot deletion")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_import(lex, import_id: str) -> None:
    """Remove the bot an import made, once the import settles, then the import record."""
    try:
        job = _poll(lambda: lex.describe_import(importId=import_id),
                    lambda d: d["importStatus"] in SETTLED_IMPORT, 240, "the import")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if job.get("importedResourceId"):
        _drop_bot(lex, job["importedResourceId"])
    _teardown(lambda: lex.delete_import(importId=import_id), "ResourceNotFoundException")()


def _create_bot(ctx, lex, name: str, role_arn: str) -> str:
    # A role IAM has just created can be refused until it propagates to Lex.
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=name, roleArn=role_arn, dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    _poll(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
          120, "the source bot")
    return bot_id


def _bots_named(lex, name: str) -> list[str]:
    ids, token = [], None
    while True:
        kwargs = {"filters": [{"name": "BotName", "values": [name], "operator": "EQ"}]}
        if token:
            kwargs["nextToken"] = token
        page = lex.list_bots(**kwargs)
        ids += [b["botId"] for b in page["botSummaries"] if b["botName"] == name]
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """StartImport refuses the Append merge strategy for an uploaded bot archive and creates no bot;
    the same request with FailOnConflict imports a new bot carrying the exported intent.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/import.html
    """
    lex = ctx.client("lexv2-models")
    role_arn = _make_role(ctx)
    source_id = _create_bot(ctx, lex, ctx.unique_name("sim2real-behav-lxsrc-"), role_arn)

    lex.create_bot_locale(botId=source_id, botVersion="DRAFT", localeId=LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _poll(lambda: lex.describe_bot_locale(botId=source_id, botVersion="DRAFT",
                                          localeId=LOCALE)["botLocaleStatus"],
          lambda s: s != "Creating", 120, "the source locale")
    lex.create_intent(botId=source_id, botVersion="DRAFT", localeId=LOCALE, intentName=INTENT,
                      sampleUtterances=[{"utterance": p} for p in PHRASES])

    export_id = lex.create_export(
        resourceSpecification={"botExportSpecification": {"botId": source_id,
                                                          "botVersion": "DRAFT"}},
        fileFormat="LexJson",
    )["exportId"]
    ctx.on_cleanup(_teardown(lambda: lex.delete_export(exportId=export_id),
                             "ResourceNotFoundException"))
    export = _poll(lambda: lex.describe_export(exportId=export_id),
                   lambda d: d["exportStatus"] in ("Completed", "Failed"), 180, "the export")
    assert export["exportStatus"] == "Completed", (
        f"export ended {export['exportStatus']!r}: {export.get('failureReasons')!r}"
    )
    url, headers = ctx.endpoint_route(export["downloadUrl"])
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as rsp:
        archive = rsp.read()
    assert archive[:2] == b"PK", f"the export download began {archive[:8]!r}, not a zip archive"

    upload = lex.create_upload_url()
    import_id = upload["importId"]
    url, headers = ctx.endpoint_route(upload["uploadUrl"])
    put = urllib.request.Request(url, data=archive, method="PUT", headers=headers)
    with urllib.request.urlopen(put, timeout=60) as rsp:
        assert rsp.status == 200, f"uploading the archive answered HTTP {rsp.status}"

    first_name = ctx.unique_name("sim2real-behav-lxdst-")
    spec = {"botName": first_name, "roleArn": role_arn, "dataPrivacy": {"childDirected": False},
            "idleSessionTTLInSeconds": 300, "botTags": {"sim2real": CHECK}}
    ctx.on_cleanup(lambda: _drop_import(lex, import_id))
    got = _refusal(lambda: lex.start_import(
        importId=import_id, mergeStrategy="Append",
        resourceSpecification={"botImportSpecification": spec}))
    assert got == ("ValidationException", "mergeStrategy is not a valid value for Append."), (
        f"importing a bot archive with Append gave {got!r}"
    )
    assert _bots_named(lex, first_name) == [], (
        f"the refused StartImport still created a bot named {first_name!r}"
    )

    started = lex.start_import(importId=import_id, mergeStrategy="FailOnConflict",
                               resourceSpecification={"botImportSpecification": spec})
    assert started["importId"] == import_id, (
        f"StartImport answered import id {started['importId']!r}, not the one it was handed"
    )

    job = _poll(lambda: lex.describe_import(importId=import_id),
                lambda d: d["importStatus"] in SETTLED_IMPORT, 240, "the import")
    assert job["importStatus"] == "Completed", (
        f"the import ended {job['importStatus']!r}: {job.get('failureReasons')!r}"
    )
    assert job["resourceSpecification"]["botImportSpecification"]["botName"] == first_name, (
        f"the settled import names bot "
        f"{job['resourceSpecification']['botImportSpecification']['botName']!r}"
    )
    imported_id = job["importedResourceId"]
    assert imported_id != source_id, "the import overwrote the source bot instead of a new one"
    assert lex.describe_bot(botId=imported_id)["botName"] == first_name, (
        "the imported bot does not carry the name StartImport gave it"
    )

    intents = lex.list_intents(botId=imported_id, botVersion="DRAFT", localeId=LOCALE,
                               filters=[{"name": "IntentName", "values": [INTENT],
                                         "operator": "EQ"}])["intentSummaries"]
    assert [i["intentName"] for i in intents] == [INTENT], (
        f"the imported locale lists intents {[i['intentName'] for i in intents]!r}"
    )
    detail = lex.describe_intent(botId=imported_id, botVersion="DRAFT", localeId=LOCALE,
                                 intentId=intents[0]["intentId"])
    carried = sorted(u["utterance"] for u in detail.get("sampleUtterances", []))
    assert carried == sorted(PHRASES), f"the imported intent carries utterances {carried!r}"

    assert _bots_named(lex, first_name) == [imported_id], (
        "listing by the imported name does not return exactly the imported bot"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
