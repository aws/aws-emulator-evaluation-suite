"""create-domain-with-key-awaiting-imported-material-rejected-until-imported."""
from __future__ import annotations

import hashlib
import os
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from behavioral_harness import tags

CHECK = "create-domain-with-key-awaiting-imported-material-rejected-until-imported"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]

_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _ignoring(codes, undo):
    """Cleanup that runs ``undo`` and lets only the resource's own not-found codes pass."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _refusal(call):
    """``(code, message)`` the call is refused with; raises if the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; a schedule already in place counts once read back."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _drop_domain(ca, name: str, budget_s: float = 120.0) -> None:
    """Delete the domain and read until it is gone, so the key outlives every use of it."""
    try:
        ca.delete_domain(domain=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ca.describe_domain(domain=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} still describes {budget_s}s after its delete")
        time.sleep(2)


def _import_material(kms, key_id: str) -> None:
    """Wrap 256 fresh bits under the key's import public key and import them, never expiring."""
    params = kms.get_parameters_for_import(
        KeyId=key_id, WrappingAlgorithm="RSAES_OAEP_SHA_256", WrappingKeySpec="RSA_2048"
    )
    public = serialization.load_der_public_key(params["PublicKey"])
    wrapped = public.encrypt(
        os.urandom(32),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    kms.import_key_material(
        KeyId=key_id, ImportToken=params["ImportToken"], EncryptedKeyMaterial=wrapped,
        ExpirationModel="KEY_MATERIAL_DOES_NOT_EXPIRE",
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """CreateDomain refuses an EXTERNAL-origin key still awaiting its material and creates no
    domain; once material is imported the same request succeeds and an asset round-trips.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-overview.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-byok-").lower()
    repo = ctx.unique_name("sim2real-xsvc-byok-repo-")

    meta = kms.create_key(
        Origin="EXTERNAL",
        Description="sim2real-xsvc key whose material is imported after a refused domain",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey answered a KeyId shaped {key_id!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", key_arn), (
        f"CreateKey answered an ARN shaped {key_arn!r}"
    )
    ctx.on_cleanup(lambda: _retire_key(kms, key_id))
    assert (meta["Origin"], meta["KeyState"]) == ("EXTERNAL", "PendingImport"), (
        f"an EXTERNAL key without material reported origin {meta['Origin']!r} and state "
        f"{meta['KeyState']!r}, expected EXTERNAL and PendingImport"
    )

    request = dict(domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}])
    refused = _refusal(lambda: ca.create_domain(**request))
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    assert refused == ("ValidationException", "KMS key is invalid or lacks permission to create grants."), (
        f"CreateDomain with a key awaiting its material answered {refused!r}"
    )
    absent = _refusal(lambda: ca.describe_domain(domain=domain))
    missing = (f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.")
    assert absent == ("ResourceNotFoundException", missing), (
        f"after the refusal DescribeDomain answered {absent!r}"
    )

    _import_material(kms, key_id)
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"after the import the key reported {state!r}, expected Enabled"

    created = ca.create_domain(**request)["domain"]
    assert (created["name"], created["status"], created["encryptionKey"]) == (domain, "Active", key_arn), (
        f"the imported key's domain came back as name={created['name']!r}, status="
        f"{created['status']!r}, encryptionKey={created['encryptionKey']!r}; expected "
        f"{domain!r}, 'Active' and the key's ARN"
    )

    ca.create_repository(domain=domain, repository=repo, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_ignoring(
        ("ResourceNotFoundException",), lambda: ca.delete_repository(domain=domain, repository=repo)))
    body = f"bytes sealed by imported material in {domain}\n".encode()
    coords = dict(domain=domain, repository=repo, format="generic", namespace="sim2real",
                  package="imported", packageVersion="1.0.0")
    ca.publish_package_version(assetContent=body, assetName="payload.txt",
                               assetSHA256=hashlib.sha256(body).hexdigest(), **coords)
    read = ca.get_package_version_asset(asset="payload.txt", **coords)["asset"].read()
    assert read == body, f"the asset read back as {read!r}, expected the {len(body)} bytes published"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
