"""vocabulary-batch-delete-rejects-unknown-id-beside-deleted-entry."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vocabulary-batch-delete-rejects-unknown-id-beside-deleted-entry"
GROUP = "custom-vocabulary"
SERVICES = ["lexv2-models"]

_LOCALE = "en_US"
_ITEM_ID = re.compile(r"[0-9A-Z]{10}")
_SEEDED = {"marrowfield": 2, "brisketon": 1}
_LEX_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, settled, budget_s, what):
    """Read until ``settled(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _remove_bot(lex, bot_id) -> None:
    """Delete the bot and wait until it is gone, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still readable 40 s after DeleteBot")


def _bot_with_vocabulary(ctx, lex) -> dict:
    """A DRAFT en_US locale of a new bot whose custom vocabulary is imported from _SEEDED."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-lexcv-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LEX_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_id = None
    for attempt in range(6):  # a new role can take a few seconds to become usable by Lex
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-cvbot-"), roleArn=role_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(1 + attempt)
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lex, b))
    _poll(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
          150, "the new bot")

    lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.4,
    )
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    _poll(lambda: lex.describe_bot_locale(**where)["botLocaleStatus"],
          lambda s: s == "NotBuilt", 150, "the new locale")

    rows = "".join(f"{phrase}\t{weight}\n" for phrase, weight in _SEEDED.items())
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("CustomVocabulary.tsv", "phrase\tweight\n" + rows)
    upload = lex.create_upload_url()
    url, headers = ctx.endpoint_route(upload["uploadUrl"])
    put = urllib.request.Request(url, data=archive.getvalue(), method="PUT", headers=headers)
    with urllib.request.urlopen(put, timeout=30) as resp:
        assert resp.status == 200, f"the vocabulary upload answered HTTP {resp.status}"
    lex.start_import(
        importId=upload["importId"], mergeStrategy="Overwrite",
        resourceSpecification={"customVocabularyImportSpecification": where},
    )
    ctx.on_cleanup(_teardown(lambda i=upload["importId"]: lex.delete_import(importId=i),
                             "ResourceNotFoundException"))
    done = _poll(lambda: lex.describe_import(importId=upload["importId"]),
                 lambda d: d["importStatus"] in ("Completed", "Failed"), 180, "the import")
    assert done["importStatus"] == "Completed", (
        f"the vocabulary import ended {done['importStatus']!r}: {done.get('failureReasons')!r}"
    )
    return where


def _items(lex, where) -> dict:
    """phrase -> item for every entry of the locale's custom vocabulary."""
    found, token = {}, None
    while True:
        page = lex.list_custom_vocabulary_items(**where, **({"nextToken": token} if token else {}))
        for item in page["customVocabularyItems"]:
            found[item["phrase"]] = item
        token = page.get("nextToken")
        if not token:
            return found


def _item_id(value, what):
    """Return ``value`` after asserting it has the custom vocabulary item id shape."""
    assert isinstance(value, str) and _ITEM_ID.fullmatch(value), (
        f"{what} is {value!r}, not a 10-character uppercase alphanumeric item id"
    )
    return value


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """One BatchDeleteCustomVocabularyItem call removes the entry it names that exists and refuses,
    by its id, the one that does not; deleting the removed id again is refused the same way.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_BatchDeleteCustomVocabularyItem.html
    """
    lex = ctx.client("lexv2-models")
    where = _bot_with_vocabulary(ctx, lex)
    before = _poll(lambda: _items(lex, where), lambda m: set(m) == set(_SEEDED), 60,
                   "the imported vocabulary")
    doomed = _item_id(before["marrowfield"]["itemId"], "the listed itemId of the entry to delete")
    absent = _item_id("Q0Q0Q0Q0Q0", "the made-up id")
    assert absent not in {i["itemId"] for i in before.values()}, "the made-up id is a real item id"

    answer = lex.batch_delete_custom_vocabulary_item(
        **where, customVocabularyItemList=[{"itemId": doomed}, {"itemId": absent}],
    )
    refused = [(e["itemId"], e["errorCode"], e["errorMessage"]) for e in answer["errors"]]
    expected = [(absent, "RESOURCE_DOES_NOT_EXIST",
                 f"Failed to delete resource with id: {absent} since it does not exist.")]
    assert refused == expected, f"the refused entries were {refused!r}, expected {expected!r}"
    removed = [(r["itemId"], r.get("weight")) for r in answer["resources"]]
    assert removed == [(doomed, _SEEDED["marrowfield"])], (
        f"the call reported deleting {removed!r}, expected only the existing entry with weight "
        f"{_SEEDED['marrowfield']}"
    )

    after = _poll(lambda: _items(lex, where), lambda m: "marrowfield" not in m, 60,
                  "the deleted phrase leaving the vocabulary")
    assert set(after) == {"brisketon"}, (
        f"the vocabulary holds {sorted(after)!r}, expected only the entry the call did not name"
    )
    assert after["brisketon"] == before["brisketon"], (
        f"the untouched entry changed from {before['brisketon']!r} to {after['brisketon']!r}"
    )

    again = lex.batch_delete_custom_vocabulary_item(
        **where, customVocabularyItemList=[{"itemId": doomed}],
    )
    again_refused = [(e["itemId"], e["errorCode"], e["errorMessage"]) for e in again["errors"]]
    assert again_refused == [(doomed, "RESOURCE_DOES_NOT_EXIST",
                              f"Failed to delete resource with id: {doomed} since it does not exist.")], (
        f"deleting the removed id again answered errors {again_refused!r}"
    )
    assert again["resources"] == [], (
        f"deleting the removed id again reported deleting {again['resources']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
