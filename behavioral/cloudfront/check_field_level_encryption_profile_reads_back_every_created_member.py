"""field-level-encryption-profile-reads-back-every-created-member."""
from __future__ import annotations

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "field-level-encryption-profile-reads-back-every-created-member"
GROUP = "field-level-encryption"
SERVICES = ["cloudfront"]

_PROVIDER = "payments-vault:card_keys"
_PATTERNS = ["DateOfBirth", "CreditCard*", "billing.postal_code", "items[0]-sku"]
_COMMENT = "encrypts card and identity fields posted to the checkout form"
_GONE_PROFILE = "The specified field level encryption profile does not exist."


def _public_key_pem() -> str:
    """A fresh 2048-bit RSA public key in PEM form, the size field-level encryption accepts."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _drop(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _listed_profile(cf, profile_id: str):
    """The ListFieldLevelEncryptionProfiles summary for ``profile_id``, walking every page."""
    marker = None
    while True:
        kwargs = {"MaxItems": "100"}
        if marker:
            kwargs["Marker"] = marker
        page = cf.list_field_level_encryption_profiles(**kwargs)["FieldLevelEncryptionProfileList"]
        for item in page.get("Items", []):
            if item["Id"] == profile_id:
                return item
        marker = page.get("NextMarker")
        if not marker:
            return None


def _assert_entities(where: str, entities: dict, key_id: str) -> None:
    assert entities["Quantity"] == 1, f"{where}: EncryptionEntities.Quantity {entities['Quantity']!r}, expected 1"
    items = entities["Items"]
    assert len(items) == 1, f"{where}: {len(items)} encryption entities, expected 1"
    entity = items[0]
    assert entity["PublicKeyId"] == key_id, f"{where}: PublicKeyId is not the key the profile was created with"
    assert entity["ProviderId"] == _PROVIDER, f"{where}: ProviderId {entity['ProviderId']!r}, expected {_PROVIDER!r}"
    patterns = entity["FieldPatterns"]
    assert patterns["Quantity"] == len(_PATTERNS), (
        f"{where}: FieldPatterns.Quantity {patterns['Quantity']!r}, expected {len(_PATTERNS)}"
    )
    assert sorted(patterns["Items"]) == sorted(_PATTERNS), (
        f"{where}: field patterns {sorted(patterns['Items'])!r}, expected {sorted(_PATTERNS)!r}"
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every member a field-level encryption profile is created with, its provider, wildcard and
    bracketed field patterns included, reads back unchanged through Get, GetConfig and List.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/field-level-encryption.html
    """
    cf = ctx.client("cloudfront")

    key_name = ctx.unique_name("sim2real-flekey-")
    key = cf.create_public_key(
        PublicKeyConfig={
            "CallerReference": key_name,
            "Name": key_name,
            "EncodedKey": _public_key_pem(),
            "Comment": "checkout form encryption key",
        }
    )
    key_id = key["PublicKey"]["Id"]
    ctx.on_cleanup(
        _drop(
            lambda k=key_id: cf.delete_public_key(Id=k, IfMatch=cf.get_public_key(Id=k)["ETag"]),
            "NoSuchPublicKey",
        )
    )

    name = ctx.unique_name("sim2real-fleprof-")
    caller_ref = ctx.unique_name("sim2real-flepref-")
    created = cf.create_field_level_encryption_profile(
        FieldLevelEncryptionProfileConfig={
            "Name": name,
            "CallerReference": caller_ref,
            "Comment": _COMMENT,
            "EncryptionEntities": {
                "Quantity": 1,
                "Items": [
                    {
                        "PublicKeyId": key_id,
                        "ProviderId": _PROVIDER,
                        "FieldPatterns": {"Quantity": len(_PATTERNS), "Items": list(_PATTERNS)},
                    }
                ],
            },
        }
    )
    profile_id = created["FieldLevelEncryptionProfile"]["Id"]
    ctx.on_cleanup(
        _drop(
            lambda p=profile_id: cf.delete_field_level_encryption_profile(
                Id=p, IfMatch=cf.get_field_level_encryption_profile(Id=p)["ETag"]
            ),
            "NoSuchFieldLevelEncryptionProfile",
        )
    )
    create_etag = created["ETag"]

    config_read = cf.get_field_level_encryption_profile_config(Id=profile_id)
    stored = config_read["FieldLevelEncryptionProfileConfig"]
    assert stored["Name"] == name, f"GetConfig: Name {stored['Name']!r}, expected {name!r}"
    assert stored["CallerReference"] == caller_ref, (
        f"GetConfig: CallerReference {stored['CallerReference']!r}, expected {caller_ref!r}"
    )
    assert stored["Comment"] == _COMMENT, f"GetConfig: Comment {stored['Comment']!r}, expected {_COMMENT!r}"
    _assert_entities("GetConfig", stored["EncryptionEntities"], key_id)
    assert config_read["ETag"] == create_etag, (
        f"GetConfig ETag {config_read['ETag']!r} differs from the create ETag {create_etag!r} with no update between"
    )

    full_read = cf.get_field_level_encryption_profile(Id=profile_id)
    profile = full_read["FieldLevelEncryptionProfile"]
    assert profile["Id"] == profile_id, "Get returned a profile under another Id"
    assert profile["FieldLevelEncryptionProfileConfig"] == stored, (
        f"Get and GetConfig disagree: {profile['FieldLevelEncryptionProfileConfig']!r} vs {stored!r}"
    )
    assert full_read["ETag"] == create_etag, (
        f"Get ETag {full_read['ETag']!r} differs from the create ETag {create_etag!r}"
    )

    summary = _listed_profile(cf, profile_id)
    assert summary is not None, "ListFieldLevelEncryptionProfiles does not list the created profile"
    assert summary["Name"] == name, f"List: Name {summary['Name']!r}, expected {name!r}"
    assert summary["Comment"] == _COMMENT, f"List: Comment {summary['Comment']!r}, expected {_COMMENT!r}"
    _assert_entities("List", summary["EncryptionEntities"], key_id)

    cf.delete_field_level_encryption_profile(Id=profile_id, IfMatch=create_etag)
    gone = _refusal(lambda: cf.get_field_level_encryption_profile_config(Id=profile_id))
    assert gone == ("NoSuchFieldLevelEncryptionProfile", _GONE_PROFILE), (
        f"GetConfig on the deleted profile answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
