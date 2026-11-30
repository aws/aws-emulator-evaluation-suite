"""vocabulary-batch-create-rejects-existing-and-repeated-phrases-per-entry."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vocabulary-batch-create-rejects-existing-and-repeated-phrases-per-entry"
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
    """One BatchCreateCustomVocabularyItem call stores its new phrase and refuses, per entry, a phrase
    the vocabulary holds and a phrase sent twice, each refusal keyed by its own request entry.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/vocab.html
    """
    lex = ctx.client("lexv2-models")
    where = _bot_with_vocabulary(ctx, lex)
    before = _poll(lambda: _items(lex, where), lambda m: set(m) == set(_SEEDED), 60,
                   "the imported vocabulary")

    answer = lex.batch_create_custom_vocabulary_item(
        **where,
        customVocabularyItemList=[
            {"phrase": "zephyrine"},
            {"phrase": "marrowfield"},
            {"phrase": "quillborne"},
            {"phrase": "quillborne"},
        ],
    )
    refused = sorted((e["itemId"], e["errorCode"], e["errorMessage"]) for e in answer["errors"])
    key_new, key_dup = '{"phrase":"marrowfield"}', '{"phrase":"quillborne"}'
    expected = sorted([
        (key_new, "RESOURCE_ALREADY_EXISTS",
         f"Failed to create resource with phrase: {key_new} because it already exists."),
        (key_dup, "DUPLICATE_INPUT",
         f"Failed to create resource with phrase: {key_dup} because it is a duplicate input."),
    ])
    assert refused == expected, f"the refused entries were {refused!r}, expected {expected!r}"
    assert len(answer["resources"]) == 1, (
        f"the call reported {len(answer['resources'])} created entries, expected only the new one: "
        f"{answer['resources']!r}"
    )
    created_id = _item_id(answer["resources"][0]["itemId"], "the created entry's itemId")

    after = _poll(lambda: _items(lex, where), lambda m: "zephyrine" in m, 60,
                  "the created phrase in the vocabulary")
    assert set(after) == {"marrowfield", "brisketon", "zephyrine"}, (
        f"the vocabulary holds {sorted(after)!r}; a refused phrase was stored or a seeded one lost"
    )
    assert after["zephyrine"]["itemId"] == created_id, (
        f"the listed item id of the new phrase is {after['zephyrine']['itemId']!r}, "
        f"not the id the batch answered ({created_id!r})"
    )
    assert after["marrowfield"] == before["marrowfield"], (
        f"the existing phrase changed from {before['marrowfield']!r} to {after['marrowfield']!r}"
    )

    single = lex.batch_create_custom_vocabulary_item(
        **where, customVocabularyItemList=[{"phrase": "quillborne"}],
    )
    assert single["errors"] == [] and len(single["resources"]) == 1, (
        f"the repeated phrase sent once was not created: errors={single['errors']!r}, "
        f"resources={single['resources']!r}"
    )
    single_id = _item_id(single["resources"][0]["itemId"], "the itemId of the phrase sent once")
    final = _poll(lambda: _items(lex, where), lambda m: "quillborne" in m, 60,
                  "the phrase sent once in the vocabulary")
    assert final["quillborne"]["itemId"] == single_id, (
        f"the listed id of the phrase sent once is {final['quillborne']['itemId']!r}, "
        f"not {single_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
