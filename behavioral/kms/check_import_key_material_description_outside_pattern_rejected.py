"""import-key-material-description-outside-pattern-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_der_public_key

from behavioral_harness import tags

CHECK = "import-key-material-description-outside-pattern-rejected"
GROUP = "import-validation"
SERVICES = ["kms"]

_REFUSED_DESCRIPTION = "batch#7 material"
_ACCEPTED_DESCRIPTION = "batch 7: hsm/export_v2.1-a"
_PATTERN = "^[a-zA-Z0-9:/_\\s.-]+$"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_state(kms, key_id: str) -> str:
    return kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]


def _poll_state(kms, key_id: str, want: str, budget_s: float = 60.0) -> str:
    """Read the key state until it is ``want``; raise naming the last state otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        state = _key_state(kms, key_id)
        if state == want or time.monotonic() > deadline:
            assert state == want, f"key state stayed {state!r}, expected {want!r}"
            return state
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """ImportKeyMaterial refuses a material description holding a character outside its pattern
    and imports nothing, while the same wrapped material with a legal description imports,
    is listed under that description and makes the key encrypt and decrypt.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_ImportKeyMaterial.html
    """
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-behav-kms-imp-")

    key = kms.create_key(
        Origin="EXTERNAL",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Description=name,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )
    key_id = key["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    assert key["KeyMetadata"]["KeyState"] == "PendingImport", (
        f"an EXTERNAL key started in {key['KeyMetadata']['KeyState']!r}, expected 'PendingImport'"
    )

    params = kms.get_parameters_for_import(
        KeyId=key_id, WrappingAlgorithm="RSAES_OAEP_SHA_256", WrappingKeySpec="RSA_2048"
    )
    wrapping_key = load_der_public_key(params["PublicKey"])
    material = hashlib.sha256(name.encode()).digest()
    wrapped = wrapping_key.encrypt(
        material,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )

    def _import(description: str):
        return kms.import_key_material(
            KeyId=key_id,
            ImportToken=params["ImportToken"],
            EncryptedKeyMaterial=wrapped,
            ExpirationModel="KEY_MATERIAL_DOES_NOT_EXPIRE",
            KeyMaterialDescription=description,
        )

    got = _refusal(lambda: _import(_REFUSED_DESCRIPTION))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{_REFUSED_DESCRIPTION}' at 'keyMaterialDescription' "
        f"failed to satisfy constraint: Member must satisfy regular expression pattern: {_PATTERN}",
    )
    assert got == want, f"a '#' in the material description was refused with {got!r}, expected {want!r}"
    state = _key_state(kms, key_id)
    assert state == "PendingImport", f"after the refused import the key is {state!r}, expected 'PendingImport'"

    imported = _import(_ACCEPTED_DESCRIPTION)
    material_id = imported["KeyMaterialId"]
    assert len(material_id) == 64 and all(c in "0123456789abcdef" for c in material_id), (
        f"the import returned key material id {material_id!r}, expected 64 lowercase hex digits"
    )
    _poll_state(kms, key_id, "Enabled")

    rotations = [
        r
        for page in kms.get_paginator("list_key_rotations").paginate(
            KeyId=key_id, IncludeKeyMaterial="ALL_KEY_MATERIAL"
        )
        for r in page["Rotations"]
    ]
    listed = [(r.get("KeyMaterialId"), r.get("KeyMaterialDescription"), r.get("ImportState")) for r in rotations]
    assert listed == [(material_id, _ACCEPTED_DESCRIPTION, "IMPORTED")], (
        f"ListKeyRotations shows {listed!r}, expected the one imported material under the legal description"
    )

    plaintext = b"imported material round trip"
    blob = kms.encrypt(KeyId=key_id, Plaintext=plaintext)["CiphertextBlob"]
    back = kms.decrypt(CiphertextBlob=blob)
    assert back["Plaintext"] == plaintext, f"decrypt returned {back['Plaintext']!r}, expected {plaintext!r}"
    assert back["KeyId"].endswith(f":key/{key_id}"), (
        f"decrypt names a key of shape {back['KeyId'][-40:]!r}, not the imported key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
