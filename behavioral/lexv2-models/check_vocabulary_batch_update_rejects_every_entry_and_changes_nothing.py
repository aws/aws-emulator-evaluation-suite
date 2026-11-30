"""vocabulary-batch-update-rejects-every-entry-and-changes-nothing."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vocabulary-batch-update-rejects-every-entry-and-changes-nothing"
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
    """BatchUpdateCustomVocabularyItem answers a batch whose every entry it refuses (unknown ids, one
    id sent twice) with a per-entry error each and changes nothing; a valid update then lands.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/vocab.html
    """
    lex = ctx.client("lexv2-models")
    where = _bot_with_vocabulary(ctx, lex)
    before = _poll(lambda: _items(lex, where), lambda m: set(m) == set(_SEEDED), 60,
                   "the imported vocabulary")
    real = _item_id(before["brisketon"]["itemId"], "the listed itemId of the entry to update")
    ghosts = [_item_id(g, "a made-up id") for g in ("W1W1W1W1W1", "W2W2W2W2W2")]
    assert not set(ghosts) & {i["itemId"] for i in before.values()}, "a made-up id is a real item id"

    unknown = lex.batch_update_custom_vocabulary_item(
        **where,
        customVocabularyItemList=[
            {"itemId": ghosts[0], "phrase": "tamberlode", "weight": 3},
            {"itemId": ghosts[1], "phrase": "oskerine", "weight": 3},
        ],
    )
    refused = sorted((e["itemId"], e["errorCode"], e["errorMessage"]) for e in unknown["errors"])
    expected = sorted(
        (g, "RESOURCE_DOES_NOT_EXIST", f"Failed to update resource with id: {g} because it does not exist.")
        for g in ghosts
    )
    assert refused == expected, f"the refused entries were {refused!r}, expected {expected!r}"
    assert unknown["resources"] == [], f"the call reported updating {unknown['resources']!r}"

    twice = lex.batch_update_custom_vocabulary_item(
        **where,
        customVocabularyItemList=[
            {"itemId": real, "phrase": "brisketon", "weight": 0},
            {"itemId": real, "phrase": "brisketon", "weight": 3},
        ],
    )
    twice_refused = [(e["itemId"], e["errorCode"], e["errorMessage"]) for e in twice["errors"]]
    assert twice_refused == [(
        real, "DUPLICATE_INPUT",
        f"Failed to update resource with id: {real} because the input list contains a duplicate of this id.",
    )], f"sending one id twice answered errors {twice_refused!r}"
    assert twice["resources"] == [], f"sending one id twice reported updating {twice['resources']!r}"

    for read in range(4):  # a refused update that lands late shows up in one of these reads
        unchanged = _items(lex, where)
        assert unchanged == before, (
            f"read {read + 1} after the refused batches found the vocabulary changed from "
            f"{before!r} to {unchanged!r}"
        )
        time.sleep(2)

    valid = lex.batch_update_custom_vocabulary_item(
        **where, customVocabularyItemList=[{"itemId": real, "phrase": "brisketon", "weight": 3}],
    )
    assert valid["errors"] == [] and [r["itemId"] for r in valid["resources"]] == [real], (
        f"the valid update answered errors={valid['errors']!r}, resources={valid['resources']!r}"
    )
    after = _poll(lambda: _items(lex, where), lambda m: m["brisketon"].get("weight") == 3, 60,
                  "the updated weight")
    assert after["brisketon"]["itemId"] == real, (
        f"the updated entry has a new id {after['brisketon']['itemId']!r}"
    )
    assert after["marrowfield"] == before["marrowfield"], (
        f"the entry the update did not name changed to {after['marrowfield']!r}"
    )
    expected_after = {**before, "brisketon": {**before["brisketon"], "weight": 3}}
    assert after == expected_after, (
        f"after the valid update the vocabulary is {after!r}, expected only the named entry's "
        f"weight changed: {expected_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
