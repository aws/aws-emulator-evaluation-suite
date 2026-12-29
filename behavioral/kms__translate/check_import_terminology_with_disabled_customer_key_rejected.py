"""import-terminology-with-disabled-customer-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-terminology-with-disabled-customer-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "translate"]

_GLOSSARY = b"en,fr\nlighthouse,phare\n"
_KEY_STATE_WINDOW_S = 120.0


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


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _window(ctx) -> float:
    """The propagation window for a key state change, kept under the check's remaining time."""
    left = ctx.time_left()
    return _KEY_STATE_WINDOW_S if left is None else max(5.0, min(_KEY_STATE_WINDOW_S, left - 60))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ImportTerminology refuses a customer managed key while it is disabled and creates nothing;
    the same import succeeds once the key is enabled, and the terminology then names that key.
    """
    kms = ctx.client("kms")
    translate = ctx.client("translate")

    key_arn = kms.create_key(
        Description="sim2real translate terminology key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key_arn))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]+", key_arn), (
        f"CreateKey returned a key ARN of unexpected shape: {key_arn!r}"
    )
    name = ctx.unique_name("sim2real-xsvc-trl-term-")[:256]

    key_spec = {"Type": "KMS", "Id": key_arn}

    def _import():
        return translate.import_terminology(
            Name=name,
            MergeStrategy="OVERWRITE",
            TerminologyData={"File": _GLOSSARY, "Format": "CSV"},
            EncryptionKey=key_spec,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    kms.disable_key(KeyId=key_arn)
    ctx.on_cleanup(_teardown(lambda: translate.delete_terminology(Name=name), "ResourceNotFoundException"))
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"key reports state {state!r} after DisableKey"

    # A key state change reaches the service eventually: an import accepted while the disable is
    # still propagating is undone and tried again until the refusal shows, within a bounded window.
    deadline = time.monotonic() + _window(ctx)
    delay = 2.0
    while True:
        try:
            _import()
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        translate.delete_terminology(Name=name)
        if time.monotonic() > deadline:
            raise AssertionError("ImportTerminology still accepted a disabled key after its propagation window")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    want = ("InvalidParameterValueException", f"Unable to create Grant for the KMS key {key_arn}")
    assert got == want, f"disabled-key import was refused with {got!r}"
    absent = _refusal(lambda: translate.get_terminology(Name=name, TerminologyDataFormat="CSV"))
    assert absent[0] == "ResourceNotFoundException", f"refused import left a terminology behind: {absent!r}"

    kms.enable_key(KeyId=key_arn)
    deadline = time.monotonic() + _window(ctx)
    delay = 2.0
    while True:
        try:
            _import()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != want[0] or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    props = translate.get_terminology(Name=name, TerminologyDataFormat="CSV")["TerminologyProperties"]
    assert props.get("EncryptionKey") == key_spec, (
        f"terminology reports key {props.get('EncryptionKey')!r}"
    )
    assert props["TermCount"] == 1 and props["TargetLanguageCodes"] == ["fr"], (
        f"terminology reports {props['TermCount']!r} terms for {props['TargetLanguageCodes']!r}"
    )
    out = translate.translate_text(
        Text="The lighthouse is closed.", SourceLanguageCode="en", TargetLanguageCode="fr",
        TerminologyNames=[name],
    )
    assert "phare" in out["TranslatedText"].lower(), f"terminology not applied: {out['TranslatedText']!r}"
    assert [t["Name"] for t in out.get("AppliedTerminologies", [])] == [name], (
        f"applied terminologies {out.get('AppliedTerminologies')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
