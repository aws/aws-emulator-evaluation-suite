"""apikey-decrypt-altered-ciphertext-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apikey-decrypt-altered-ciphertext-rejected"
GROUP = "api-keys"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
_KEY_SHAPE = re.compile(r"^\S{1,2048}$")
# The refusal's fixed text; the refused key follows it as the parameter.
_ALTERED_KEY_PREFIX = "Error reason: Your request in not valid., field: null, parameter: "


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message, http status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("GetDecryptedAPIKey accepted an API key with one altered character")


def _alter_one_char(key: str) -> str:
    """The key with its middle character replaced, keeping its length and alphabet."""
    mid = len(key) // 2
    swap = "A" if key[mid] != "A" else "B"
    return key[:mid] + swap + key[mid + 1:]


def _listed_keys(w) -> list[str]:
    keys, marker = [], None
    while True:
        kwargs = {"Scope": SCOPE, "Limit": 100}
        if marker:
            kwargs["NextMarker"] = marker
        page = w.list_api_keys(**kwargs)
        keys += [s["APIKey"] for s in page.get("APIKeySummaries", [])]
        marker = page.get("NextMarker")
        if not marker:
            return keys


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetDecryptedAPIKey refuses a well-formed key with one ciphertext character altered with
    WAFInvalidParameterException naming the altered value, while the issued key still decrypts.
    """
    w = ctx.client("wafv2")
    domain = f"{uuid.uuid4().hex[:12]}.example.com"

    key = w.create_api_key(Scope=SCOPE, TokenDomains=[domain])["APIKey"]
    ctx.on_cleanup(_teardown(lambda k=key: w.delete_api_key(Scope=SCOPE, APIKey=k),
                             "WAFNonexistentItemException"))
    assert _KEY_SHAPE.match(key), f"CreateAPIKey returned a key of length {len(key)} with whitespace"

    before = w.get_decrypted_api_key(Scope=SCOPE, APIKey=key)
    assert before["TokenDomains"] == [domain], (
        f"the issued key decrypted to token domains {before['TokenDomains']!r}, expected [{domain!r}]"
    )

    altered = _alter_one_char(key)
    assert altered != key and len(altered) == len(key), "the altered key must differ in one place"
    code, message, status = _refusal(
        lambda: w.get_decrypted_api_key(Scope=SCOPE, APIKey=altered)
    )
    assert (code, status) == ("WAFInvalidParameterException", 400), (
        f"an altered key was refused with {code!r} (HTTP {status}), "
        "expected WAFInvalidParameterException (HTTP 400)"
    )
    masked = message.replace(altered, "<key>")
    assert (
        message.startswith(_ALTERED_KEY_PREFIX)
        and message.endswith(altered)
        and len(message) == len(_ALTERED_KEY_PREFIX) + len(altered)
    ), f"refusal message {masked!r} is not {_ALTERED_KEY_PREFIX!r} followed by the refused key"

    after = w.get_decrypted_api_key(Scope=SCOPE, APIKey=key)
    assert after["TokenDomains"] == [domain], (
        f"after the refusal the issued key decrypted to {after['TokenDomains']!r}"
    )
    assert after["CreationTimestamp"] == before["CreationTimestamp"], (
        f"the issued key's creation time moved from {before['CreationTimestamp']!r} "
        f"to {after['CreationTimestamp']!r}"
    )

    listed = _listed_keys(w)
    assert listed.count(key) == 1, f"ListAPIKeys lists the issued key {listed.count(key)} times"
    assert altered not in listed, "ListAPIKeys lists the altered key, which was never issued"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
