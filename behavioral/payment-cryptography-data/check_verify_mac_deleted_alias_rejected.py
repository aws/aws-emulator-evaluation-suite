"""verify-mac-deleted-alias-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-mac-deleted-alias-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

MESSAGE_HEX = b"settlement batch 0042".hex().upper()
HMAC_ATTRS = {"Algorithm": "HMAC"}


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, object]:
    """(code, message, ResourceId) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("ResourceId")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _first_refusal(fn, *, budget_s: float, cap_s: float) -> tuple[str, str, object]:
    """Repeat ``fn`` until it is refused, then return that refusal like ``_refusal``.

    Data-plane alias resolution converges after DeleteAlias, so a success is allowed until then.
    """
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            fn()
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", ""), exc.response.get("ResourceId")
        if time.monotonic() + pause > deadline:
            if budget_s < cap_s:
                raise TimeoutError(
                    "the deleted alias still served the call: "
                    "the run budget ended first; not graded"
                )
            raise AssertionError(f"the deleted alias still served the call after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """After DeleteAlias, VerifyMac through that alias comes to be refused as not found, while the
    same MAC still verifies against the key ARN the alias named: deleting an alias leaves its key usable.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_VerifyMac.html
    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-managealias.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    key = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "HMAC_SHA256",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_M7_HMAC_KEY",
            "KeyModesOfUse": {"Generate": True, "Verify": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    key_arn = key["KeyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda arn=key_arn: pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3),
            "ResourceNotFoundException",
        )
    )

    alias = "alias/" + ctx.unique_name("sim2real-pcd-macalias-")
    pc.create_alias(AliasName=alias, KeyArn=key_arn)
    ctx.on_cleanup(
        _teardown(lambda name=alias: pc.delete_alias(AliasName=name), "ResourceNotFoundException")
    )

    mac = data.generate_mac(KeyIdentifier=alias, MessageData=MESSAGE_HEX, GenerationAttributes=HMAC_ATTRS)
    assert mac["KeyArn"] == key_arn, "GenerateMac through the alias resolved to a different key ARN"
    tag = mac["Mac"]
    assert len(tag) == 2 * hashlib.sha256().digest_size, f"an HMAC-SHA256 tag of {len(tag)} hex chars: {tag!r}"

    def verify_through(identifier):
        return data.verify_mac(
            KeyIdentifier=identifier, MessageData=MESSAGE_HEX, Mac=tag, VerificationAttributes=HMAC_ATTRS
        )

    # Positive control: the alias verifies its own MAC while it exists.
    ok = verify_through(alias)
    assert ok["KeyArn"] == key_arn, "VerifyMac through the live alias resolved to a different key ARN"

    pc.delete_alias(AliasName=alias)
    gone_code, gone_message, _ = _refusal(lambda: pc.get_alias(AliasName=alias))
    assert (gone_code, gone_message) == ("ResourceNotFoundException", ""), (
        f"reading the deleted alias gave {(gone_code, gone_message)!r}"
    )

    code, message, resource = _first_refusal(
        lambda: verify_through(alias), budget_s=_budget_s(ctx, 240.0, 60), cap_s=240.0
    )
    assert (code, message) == ("ResourceNotFoundException", ""), (
        f"VerifyMac through the deleted alias gave {(code, message)!r}"
    )
    # The not-found answer names the alias qualified by the caller's account.
    assert resource == f"{ctx.account}/{alias}", (
        f"the refusal named resource {resource!r}, expected the account-qualified alias"
    )

    by_arn = verify_through(key_arn)
    assert by_arn["KeyArn"] == key_arn, "VerifyMac by key ARN answered for a different key"
    assert by_arn["KeyCheckValue"] == key["KeyCheckValue"], (
        f"KeyCheckValue {by_arn['KeyCheckValue']!r} differs from the key's {key['KeyCheckValue']!r}"
    )
    state = pc.get_key(KeyIdentifier=key_arn)["Key"]["KeyState"]
    assert state == "CREATE_COMPLETE", f"deleting the alias moved its key to state {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
