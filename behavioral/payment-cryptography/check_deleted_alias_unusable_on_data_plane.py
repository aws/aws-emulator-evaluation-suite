"""deleted-alias-unusable-on-data-plane."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-alias-unusable-on-data-plane"
GROUP = "aliases"
SERVICES = ["payment-cryptography"]

_HEX = "00112233445566778899AABBCCDDEEFF"


def _refusal(fn) -> tuple[str, str, dict]:
    """The code, message and extra members ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        extra = {k: v for k, v in exc.response.items() if k not in ("Error", "ResponseMetadata")}
        return err["Code"], err.get("Message", ""), extra
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(pc, alias):
    return [a for page in pc.get_paginator("list_aliases").paginate()
            for a in page["Aliases"] if a["AliasName"] == alias]


def _encrypt(pcd, ident):
    return pcd.encrypt_data(KeyIdentifier=ident, PlainText=_HEX,
                            EncryptionAttributes={"Symmetric": {"Mode": "ECB"}})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """After DeleteAlias the name is gone everywhere: GetAlias, ListAliases and a data-plane
    call through it answer as for a name never created, and the name can be created again.
    """
    pc = ctx.client("payment-cryptography")
    pcd = ctx.client("payment-cryptography-data")
    alias = "alias/" + ctx.unique_name("sim2real-pcdl-")

    pc.create_alias(AliasName=alias)
    ctx.on_cleanup(_teardown(lambda a=alias: pc.delete_alias(AliasName=a),
                             "ResourceNotFoundException"))
    # While the alias exists, the data plane resolves it and refuses it only for lacking a key.
    text = "Invalid request for operation EncryptData"
    before = _refusal(lambda: _encrypt(pcd, alias))
    assert before == ("ValidationException", text, {"message": text}), (
        f"EncryptData via the live keyless alias was refused with {before!r}"
    )

    pc.delete_alias(AliasName=alias)

    gone = _refusal(lambda: pc.get_alias(AliasName=alias))
    assert gone == ("ResourceNotFoundException", "", {"ResourceId": alias}), (
        f"GetAlias after DeleteAlias answered {gone!r}"
    )
    # The data plane may keep resolving the deleted name for a while: poll until it lets go.
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 90.0))
    deadline = time.monotonic() + cap
    after = _refusal(lambda: _encrypt(pcd, alias))
    while after == before and time.monotonic() < deadline:
        time.sleep(2)
        after = _refusal(lambda: _encrypt(pcd, alias))
    assert after == ("ResourceNotFoundException", "", {"ResourceId": f"{ctx.account}/{alias}"}), (
        f"EncryptData via the deleted alias was refused with {after!r}"
    )
    again = _refusal(lambda: pc.delete_alias(AliasName=alias))
    assert again == ("ResourceNotFoundException", "", {"ResourceId": alias}), (
        f"a second DeleteAlias of the name answered {again!r}"
    )

    listed = _listed(pc, alias)
    while listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed(pc, alias)
    assert listed == [], f"ListAliases still holds the deleted alias: {listed!r}"

    remade = pc.create_alias(AliasName=alias)["Alias"]
    assert remade == {"AliasName": alias}, f"re-creating the name answered {remade!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
