"""delete-export-removes-it-from-describe-and-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-export-removes-it-from-describe-and-list"
GROUP = "exports"
SERVICES = ["lexv2-models"]

_TRUST_LEX = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_LOCALE = "en_US"
_EXPORT_WAIT_S = 300


def _allowance(ctx, cap: float) -> float:
    """``cap`` seconds, cut to what the runner has left, with a 30 s floor."""
    left = ctx.time_left()
    return max(30.0, min(cap, (left if left is not None else cap) - 60.0))


def _await(read, finished, wait_s: float, what: str):
    deadline = time.monotonic() + wait_s
    while True:
        got = read()
        if finished(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {wait_s:.0f}s on {what}; last value {got!r}")
        time.sleep(2)


def _error_of(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises as ``(code, message)``; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _role_for_bot(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lexexp-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST_LEX),
        Description="sim2real role for a bot that is exported",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _undo() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_undo)
    return arn


def _delete_bot_and_wait(ctx, lex, bot_id: str) -> None:
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def _present():
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise
        return True

    _await(_present, lambda p: not p, _allowance(ctx, 120), "the bot to be deleted")


def _export_status(lex, export_id: str):
    try:
        return lex.describe_export(exportId=export_id)["exportStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _export_ids(lex, bot_id: str) -> set[str]:
    """Ids of every export ListExports serves for the bot's DRAFT version."""
    ids: set[str] = set()
    kwargs = {"botId": bot_id, "botVersion": "DRAFT", "maxResults": 50}
    while True:
        page = lex.list_exports(**kwargs)
        ids |= {s["exportId"] for s in page["exportSummaries"]}
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteExport on a completed locale export echoes its id; the export then leaves ListExports,
    DescribeExport and a second DeleteExport answer not-found, and the bot locale itself remains.
    """
    lex = ctx.client("lexv2-models")
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-exportbot-"),
        roleArn=_role_for_bot(ctx),
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _delete_bot_and_wait(ctx, lex, bot_id))
    bot_state = _await(
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        _allowance(ctx, 240),
        "the bot leaving Creating",
    )
    assert bot_state == "Available", f"the bot settled at {bot_state!r}, expected 'Available'"

    lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.6
    )
    locale_state = _await(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)[
            "botLocaleStatus"
        ],
        lambda s: s != "Creating",
        _allowance(ctx, 240),
        "the locale leaving Creating",
    )
    assert locale_state == "NotBuilt", f"the locale settled at {locale_state!r}, expected 'NotBuilt'"

    export_id = lex.create_export(
        resourceSpecification={
            "botLocaleExportSpecification": {
                "botId": bot_id,
                "botVersion": "DRAFT",
                "localeId": _LOCALE,
            }
        },
        fileFormat="LexJson",
    )["exportId"]

    def _drop_export() -> None:
        if _export_status(lex, export_id) in (None, "Deleting"):
            return
        lex.delete_export(exportId=export_id)

    ctx.on_cleanup(_drop_export)
    finished = _await(
        lambda: _export_status(lex, export_id),
        lambda s: s not in (None, "InProgress"),
        _allowance(ctx, _EXPORT_WAIT_S),
        "the export to finish",
    )
    assert finished == "Completed", f"the export finished as {finished!r}, expected 'Completed'"
    listed = _await(
        lambda: _export_ids(lex, bot_id),
        lambda ids: export_id in ids,
        _allowance(ctx, 60),
        "ListExports to serve the completed export",
    )
    assert export_id in listed, "ListExports does not serve the completed export"

    removed = lex.delete_export(exportId=export_id)
    assert removed["exportId"] == export_id, "DeleteExport echoed an export id other than the one deleted"
    assert removed["exportStatus"] in ("Completed", "Deleting"), (
        f"DeleteExport returned exportStatus {removed['exportStatus']!r}"
    )

    _await(
        lambda: _export_status(lex, export_id),
        lambda s: s is None,
        _allowance(ctx, _EXPORT_WAIT_S),
        "DescribeExport to stop finding the deleted export",
    )
    code, message = _error_of(lambda: lex.describe_export(exportId=export_id))
    assert (code, message) == (
        "ResourceNotFoundException",
        "Failed to retrieve resource since it does not exist",
    ), f"describing the deleted export gave {code!r}: {message!r}"
    code, message = _error_of(lambda: lex.delete_export(exportId=export_id))
    assert (code, message) == (
        "PreconditionFailedException",
        f"Export with id {export_id} in the request path does not exist.",
    ), f"deleting the export a second time gave {code!r}: {message!r}"
    after = _await(
        lambda: _export_ids(lex, bot_id),
        lambda ids: export_id not in ids,
        _allowance(ctx, 60),
        "ListExports to drop the deleted export",
    )
    assert export_id not in after, "ListExports still serves the deleted export"

    locale_after = lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert locale_after["botLocaleStatus"] == "NotBuilt", (
        f"after deleting its export the locale reads {locale_after['botLocaleStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
