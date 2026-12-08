"""deleted-export-is-not-found-and-frees-the-locale-for-a-new-export."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-export-is-not-found-and-frees-the-locale-for-a-new-export"
GROUP = "export-lifecycle"
SERVICES = ["lexv2-models"]

_LOCALE = "en_GB"
_ID = re.compile(r"^[0-9A-Z]{10}$")
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/sim2real-")
_TRUST_LEX = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_MISSING = "Failed to retrieve resource since it does not exist"


def _refused_with(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; it answering at all fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    reply.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, got a success: {reply!r}")


def _settle(read, done, what: str, limit_s: float = 240.0):
    """Repeat ``read`` until ``done`` accepts it, raising with the last value at the deadline."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"waited {limit_s}s for {what}; last saw {seen!r}")
        time.sleep(2)


def _describe_or_code(lex, export_id: str):
    """DescribeExport's reply, or the (code, message) it was refused with."""
    try:
        return lex.describe_export(exportId=export_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _export_ids(lex, bot_id: str) -> set[str]:
    found: set[str] = set()
    request = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    while True:
        page = lex.list_exports(**request)
        found.update(s["exportId"] for s in page["exportSummaries"])
        if not page.get("nextToken"):
            return found
        request["nextToken"] = page["nextToken"]


def _discard_export(lex, export_id: str) -> None:
    """DeleteExport; one already deleted is refused with PreconditionFailedException."""
    try:
        lex.delete_export(exportId=export_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PreconditionFailedException":
            raise
        if _describe_or_code(lex, export_id) != ("ResourceNotFoundException", _MISSING):
            raise


def _discard_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _discard_bot(lex, bot_id: str) -> None:
    """Delete the bot, then wait for DescribeBot to stop finding it before its role is removed."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def present() -> bool:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise
        return True

    _settle(present, lambda p: not p, "the bot's deletion")


def _start_export(ctx, lex, bot_id: str) -> str:
    """Export the DRAFT locale and wait for the export to complete."""
    export_id = lex.create_export(
        resourceSpecification={"botLocaleExportSpecification": {
            "botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE,
        }},
        fileFormat="LexJson",
    )["exportId"]
    ctx.on_cleanup(lambda e=export_id: _discard_export(lex, e))
    assert _ID.match(export_id), f"CreateExport returned an export id shaped {export_id!r}"
    final = _settle(lambda: lex.describe_export(exportId=export_id),
                    lambda d: d["exportStatus"] in ("Completed", "Failed"), "the export to finish")
    assert final["exportStatus"] == "Completed", (
        f"the export ended {final['exportStatus']!r}; failureReasons={final.get('failureReasons')!r}"
    )
    return export_id


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """After DeleteExport, DescribeExport answers 404 ResourceNotFoundException, ListExports drops it,
    a second delete is refused, and the locale accepts a new export that completes.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DeleteExport.html
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    role_name = ctx.unique_name("sim2real-lexexp-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST_LEX,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _discard_role(iam, role_name))
    assert _ROLE_ARN.match(role_arn), f"CreateRole returned an ARN shaped {role_arn!r}"

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexexp-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=600,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _discard_bot(lex, bot_id))
    assert _ID.match(bot_id), f"CreateBot returned a bot id shaped {bot_id!r}"
    status = _settle(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                     lambda s: s != "Creating", "the bot leaving Creating")
    assert status == "Available", f"the bot settled at {status!r}, expected 'Available'"

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.55)
    locale = _settle(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)[
            "botLocaleStatus"],
        lambda s: s != "Creating", "the locale leaving Creating",
    )
    assert locale == "NotBuilt", f"the new locale settled at {locale!r}, expected 'NotBuilt'"

    first = _start_export(ctx, lex, bot_id)
    _settle(lambda: _export_ids(lex, bot_id), lambda ids: first in ids,
            "the completed export appearing in ListExports")

    removed = lex.delete_export(exportId=first)
    assert removed["exportId"] == first, "DeleteExport echoed an export id other than the one sent"
    assert removed["exportStatus"] == "Deleting", (
        f"DeleteExport answered status {removed['exportStatus']!r}, expected 'Deleting'"
    )

    gone = _settle(lambda: _describe_or_code(lex, first), lambda r: isinstance(r, tuple),
                   "DescribeExport refusing the deleted export")
    assert gone == ("ResourceNotFoundException", _MISSING), (
        f"DescribeExport of the deleted export answered {gone!r}"
    )
    _settle(lambda: _export_ids(lex, bot_id), lambda ids: first not in ids,
            "the deleted export leaving ListExports")

    code, message = _refused_with(lambda: lex.delete_export(exportId=first))
    assert code == "PreconditionFailedException", (
        f"a second DeleteExport of the same export answered {code!r}: {message!r}"
    )
    assert first in message, f"the second DeleteExport's refusal does not name the export: {message!r}"

    second = _start_export(ctx, lex, bot_id)
    assert second != first, "the new export reused the deleted export's id"
    listed = _settle(lambda: _export_ids(lex, bot_id), lambda ids: second in ids,
                     "the new export appearing in ListExports")
    assert first not in listed, "the deleted export reappeared in ListExports"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
