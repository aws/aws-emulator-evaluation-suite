"""start-import-rejects-bot-archive-whose-name-a-bot-holds."""
from __future__ import annotations

import json
import re
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-import-rejects-bot-archive-whose-name-a-bot-holds"
GROUP = "import"
SERVICES = ["lexv2-models"]

TRUST_LEX = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
IMPORT_TERMINAL = {"Completed", "Failed"}
LOCALE = "en_US"
GREETING = ["good morning", "hello there"]
BOT_BUSY = {"Creating", "Updating", "Importing", "Versioning", "Deleting"}
RESOURCE_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _shaped_id(value, what: str) -> str:
    """``value`` when it is a 10-character alphanumeric id, as bot and import ids are documented."""
    assert isinstance(value, str) and RESOURCE_ID.fullmatch(value), (
        f"{what} is {value!r}, not 10 characters from [0-9a-zA-Z]")
    return value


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


def _wait(ctx, read, done, what: str, cap_s: float = 240.0):
    """Read until ``done(value)`` within the check's remaining time; raise naming the last value."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s; last read {value!r}")
        time.sleep(2)


def _code_and_message(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call fails, quoting its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _exported_archive(ctx, lex, bot_id: str) -> bytes:
    """Export the bot's DRAFT as LexJson and download the zip the export serves."""
    export_id = lex.create_export(
        resourceSpecification={"botExportSpecification": {"botId": bot_id, "botVersion": "DRAFT"}},
        fileFormat="LexJson")["exportId"]
    ctx.on_cleanup(_teardown(lambda e=export_id: lex.delete_export(exportId=e),
                             "ResourceNotFoundException"))
    done = _wait(ctx, lambda: lex.describe_export(exportId=export_id),
                 lambda d: d["exportStatus"] in IMPORT_TERMINAL, "a terminal export", 180)
    assert done["exportStatus"] == "Completed", (
        f"the export settled {done['exportStatus']!r} with {done.get('failureReasons')!r}")
    url, headers = ctx.endpoint_route(done["downloadUrl"])
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as rsp:
        body = rsp.read()
    assert body[:4] == b"PK\x03\x04", f"the export served {body[:8]!r}, not a zip archive"
    return body


def _remove_bot(ctx, lex, bot_id: str) -> None:
    """Delete one bot once it is out of a busy state, and wait until it is no longer described."""
    try:
        _wait(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
              lambda s: s not in BOT_BUSY, "a settled bot before its delete", 180)
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
        _wait(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: False,
              "the bot delete", 180)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _undo_import(ctx, lex, import_id: str) -> None:
    """Once the import is terminal, delete the bot it made and then the import record."""
    try:
        job = _wait(ctx, lambda: lex.describe_import(importId=import_id),
                    lambda d: d["importStatus"] in IMPORT_TERMINAL, "a terminal import", 240)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if job.get("importedResourceId"):
        _remove_bot(ctx, lex, job["importedResourceId"])
    # DeleteImport answers an import that is already gone with PreconditionFailedException.
    _teardown(lambda: lex.delete_import(importId=import_id),
              "ResourceNotFoundException", "PreconditionFailedException")()


def _ids_named(lex, name: str) -> list[str]:
    """Every bot id ListBots reports under exactly ``name``, every page."""
    found, token = [], None
    while True:
        kw = {"filters": [{"name": "BotName", "values": [name], "operator": "EQ"}]}
        if token:
            kw["nextToken"] = token
        page = lex.list_bots(**kw)
        found += [b["botId"] for b in page["botSummaries"] if b["botName"] == name]
        token = page.get("nextToken")
        if not token:
            return sorted(found)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartImport with FailOnConflict refuses a bot archive named after an existing bot with a 409
    ConflictException and creates no bot; the same upload under a free name imports a new bot.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/import.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-lxcf-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(TRUST_LEX),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    held = ctx.unique_name("sim2real-behav-held-")
    holder = None
    for attempt in range(8):
        # A role created a moment ago may not yet be usable by Lex.
        try:
            holder = lex.create_bot(botName=held, roleArn=role_arn,
                                    dataPrivacy={"childDirected": False},
                                    idleSessionTTLInSeconds=300,
                                    botTags={"sim2real": CHECK})["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda b=holder: _remove_bot(ctx, lex, b))
    _shaped_id(holder, "CreateBot's botId")
    _wait(ctx, lambda: lex.describe_bot(botId=holder)["botStatus"], lambda s: s == "Available",
          "the holder bot Available", 120)

    lex.create_bot_locale(botId=holder, botVersion="DRAFT", localeId=LOCALE,
                          nluIntentConfidenceThreshold=0.6)
    _wait(ctx, lambda: lex.describe_bot_locale(botId=holder, botVersion="DRAFT",
                                               localeId=LOCALE)["botLocaleStatus"],
          lambda s: s not in ("Creating", "Building"), "the holder locale settled", 120)
    lex.create_intent(botId=holder, botVersion="DRAFT", localeId=LOCALE, intentName="Greet",
                      sampleUtterances=[{"utterance": u} for u in GREETING])
    archive = _exported_archive(ctx, lex, holder)

    issued = lex.create_upload_url()
    import_id = issued["importId"]
    ctx.on_cleanup(lambda i=import_id: _undo_import(ctx, lex, i))
    _shaped_id(import_id, "CreateUploadUrl's importId")
    url, headers = ctx.endpoint_route(issued["uploadUrl"])
    put = urllib.request.Request(url, data=archive, method="PUT", headers=headers)
    with urllib.request.urlopen(put, timeout=60) as rsp:
        assert rsp.status == 200, f"the archive upload answered HTTP {rsp.status}"

    def spec(name: str) -> dict:
        return {"botImportSpecification": {
            "botName": name, "roleArn": role_arn, "dataPrivacy": {"childDirected": False},
            "idleSessionTTLInSeconds": 300, "botTags": {"sim2real": CHECK}}}

    refused = _code_and_message(lambda: lex.start_import(
        importId=import_id, mergeStrategy="FailOnConflict", resourceSpecification=spec(held)))
    assert refused == ("ConflictException",
                       f"Could not perform Import operation, since the Bot (id: {holder}) "
                       f"with the same name {held} already exists"), (
        f"importing an archive under the name the holder bot has gave {refused!r}")
    record = _code_and_message(lambda: lex.describe_import(importId=import_id))
    assert record == ("ResourceNotFoundException",
                      "Unable to describe the specified Resource because it couldn't be found"), (
        f"DescribeImport after the refused StartImport answered {record!r}")
    after_refusal = _ids_named(lex, held)
    assert after_refusal == [holder], (
        f"after the refusal the held name lists {len(after_refusal)} bot(s), not only the holder")
    state = lex.describe_bot(botId=holder)["botStatus"]
    assert state == "Available", f"the holder bot is {state!r} after the refused import"

    free = ctx.unique_name("sim2real-behav-free-")
    started = lex.start_import(importId=import_id, mergeStrategy="FailOnConflict",
                               resourceSpecification=spec(free))
    assert started["importId"] == import_id, (
        f"StartImport answered import id of length {len(started['importId'])}, not the one sent")
    job = _wait(ctx, lambda: lex.describe_import(importId=import_id),
                lambda d: d["importStatus"] in IMPORT_TERMINAL, "a terminal import", 240)
    assert job["importStatus"] == "Completed", (
        f"the import under a free name settled {job['importStatus']!r}: "
        f"{job.get('failureReasons')!r}")
    made = _shaped_id(job.get("importedResourceId"), "the import's importedResourceId")
    assert made != holder, "the import under a free name wrote into the holder bot"
    under_free = _ids_named(lex, free)
    assert under_free == [made], (
        f"the free name lists {len(under_free)} bot(s), not only the imported one")
    intents = lex.list_intents(botId=made, botVersion="DRAFT", localeId=LOCALE)["intentSummaries"]
    names = [i["intentName"] for i in intents]
    assert "Greet" in names, f"the imported bot's locale lists intents {names!r}"
    after_import = _ids_named(lex, held)
    assert after_import == [holder], (
        f"after the import the held name lists {len(after_import)} bot(s), not only the holder")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
