"""vocabulary-metadata-rejects-sibling-locale-without-import."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vocabulary-metadata-rejects-sibling-locale-without-import"
GROUP = "custom-vocabulary"
SERVICES = ["lexv2-models"]

IMPORTED = "en_GB"
SIBLING = "en_US"
# Bot and import ids follow the model's Id shape: ten letters and digits.
TEN_ALNUM = re.compile(r"[0-9a-zA-Z]{10}")
TRUST_LEX = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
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


def _poll(ctx, read, ok, label: str):
    """Read until ``ok`` holds, within the time the check has left (never under 30 s)."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60)
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} did not happen; last read {seen!r}")
        time.sleep(2)


def _error_of(call) -> tuple[str, str]:
    """The ``(code, message)`` a refused call carries; a call that succeeds fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it answered {result!r}")


def _delete_bot_and_wait(ctx, lex, bot_id: str) -> None:
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + max(60.0, ctx.time_left() - 10)
    while time.monotonic() < deadline:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the deleted bot kept describing")


def _locale(ctx, lex, bot_id: str, locale_id: str) -> None:
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=locale_id,
                          nluIntentConfidenceThreshold=0.5)
    _poll(ctx, lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                               localeId=locale_id)["botLocaleStatus"],
          lambda status: status == "NotBuilt", f"locale {locale_id} reaching NotBuilt")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A vocabulary imported into one locale of a bot exists for that locale only: the bot's
    other locale is refused with ResourceNotFoundException while the imported one reads Ready.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/vocab.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-lxvsib-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=TRUST_LEX,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # Lex may reject a role IAM created moments ago until it has propagated.
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-behav-lxvsib-"), roleArn=role_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=240,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda: _delete_bot_and_wait(ctx, lex, bot_id))
    assert TEN_ALNUM.fullmatch(bot_id), (
        f"the new bot's botId has length {len(bot_id)} and is not ten letters and digits"
    )
    _poll(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
          lambda status: status == "Available", "the bot becoming Available")
    _locale(ctx, lex, bot_id, IMPORTED)
    _locale(ctx, lex, bot_id, SIBLING)

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("CustomVocabulary.tsv", "phrase\tweight\nsourdough\t2\nbriouat\t3\n")
    upload = lex.create_upload_url()
    assert TEN_ALNUM.fullmatch(upload["importId"]), (
        f"the upload's importId has length {len(upload['importId'])} and is not ten letters "
        "and digits"
    )
    url, headers = ctx.endpoint_route(upload["uploadUrl"])
    put = urllib.request.Request(url, data=archive.getvalue(), method="PUT", headers=headers)
    with urllib.request.urlopen(put, timeout=60) as rsp:
        assert rsp.status == 200, f"the upload URL answered HTTP {rsp.status}"
    lex.start_import(
        importId=upload["importId"], mergeStrategy="Overwrite",
        resourceSpecification={"customVocabularyImportSpecification": {
            "botId": bot_id, "botVersion": "DRAFT", "localeId": IMPORTED}},
    )
    ctx.on_cleanup(_teardown(lambda: lex.delete_import(importId=upload["importId"]),
                             "ResourceNotFoundException"))
    settled = _poll(ctx, lambda: lex.describe_import(importId=upload["importId"])["importStatus"],
                    lambda status: status in ("Completed", "Failed"), "the import settling")
    assert settled == "Completed", f"the import into {IMPORTED} settled as {settled!r}"

    _poll(ctx, lambda: lex.describe_custom_vocabulary_metadata(
        botId=bot_id, botVersion="DRAFT", localeId=IMPORTED)["customVocabularyStatus"],
        lambda status: status == "Ready", f"the {IMPORTED} vocabulary becoming Ready")

    sibling = _error_of(lambda: lex.describe_custom_vocabulary_metadata(
        botId=bot_id, botVersion="DRAFT", localeId=SIBLING))
    assert sibling == ("ResourceNotFoundException",
                       "Failed to retrieve resource since it does not exist"), (
        f"the {SIBLING} locale, which imported nothing, answered {sibling!r}"
    )
    listed = lex.list_custom_vocabulary_items(botId=bot_id, botVersion="DRAFT",
                                              localeId=IMPORTED, maxResults=10)
    phrases = sorted(item["phrase"] for item in listed["customVocabularyItems"])
    assert phrases == ["briouat", "sourdough"], (
        f"after the refusal the {IMPORTED} vocabulary lists {phrases!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
