"""field-level-encryption-profile-replayed-caller-reference-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "field-level-encryption-profile-replayed-caller-reference-rejected"
GROUP = "field-level-encryption"
SERVICES = ["cloudfront"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {out!r}")


def _pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def _drop(get, delete, gone: str):
    """A cleanup deleting one entity at its current ETag; ``gone`` is its not-found code."""

    def undo() -> None:
        try:
            delete(get()["ETag"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise

    return undo


def _profiles_named(cf, names: set[str]) -> list[dict]:
    found, marker = [], None
    for _ in range(50):
        page = cf.list_field_level_encryption_profiles(**({"Marker": marker} if marker else {}))
        body = page["FieldLevelEncryptionProfileList"]
        found += [p for p in body.get("Items", []) if p["Name"] in names]
        marker = body.get("NextMarker")
        if not marker:
            return found
    raise AssertionError("ListFieldLevelEncryptionProfiles did not end within 50 pages")


def _config(name: str, ref: str, key_id: str, provider: str) -> dict:
    return {
        "Name": name,
        "CallerReference": ref,
        "Comment": "card number encryption",
        "EncryptionEntities": {
            "Quantity": 1,
            "Items": [{
                "PublicKeyId": key_id,
                "ProviderId": provider,
                "FieldPatterns": {"Quantity": 1, "Items": ["CardNumber"]},
            }],
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateFieldLevelEncryptionProfile request whose CallerReference a live profile already used
    is refused, creating nothing, while a fresh CallerReference creates the profile.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CreateFieldLevelEncryptionProfile.html
    """
    cf = ctx.client("cloudfront")
    key_name = ctx.unique_name("sim2real-flekey-")
    first, second = ctx.unique_name("sim2real-flep1-"), ctx.unique_name("sim2real-flep2-")
    ref, fresh_ref = ctx.unique_name("ref-"), ctx.unique_name("ref-")
    provider = ctx.unique_name("prov-")

    key = cf.create_public_key(PublicKeyConfig={
        "CallerReference": ctx.unique_name("keyref-"), "Name": key_name, "EncodedKey": _pem(),
    })["PublicKey"]
    key_id = key["Id"]
    ctx.on_cleanup(_drop(lambda: cf.get_public_key(Id=key_id),
                         lambda e: cf.delete_public_key(Id=key_id, IfMatch=e), "NoSuchPublicKey"))

    made = cf.create_field_level_encryption_profile(
        FieldLevelEncryptionProfileConfig=_config(first, ref, key_id, provider)
    )["FieldLevelEncryptionProfile"]
    first_id = made["Id"]
    ctx.on_cleanup(_drop(
        lambda: cf.get_field_level_encryption_profile(Id=first_id),
        lambda e: cf.delete_field_level_encryption_profile(Id=first_id, IfMatch=e),
        "NoSuchFieldLevelEncryptionProfile",
    ))

    code, message = _refusal(lambda: cf.create_field_level_encryption_profile(
        FieldLevelEncryptionProfileConfig=_config(second, ref, key_id, provider)
    ))
    assert (code, message) == (
        "FieldLevelEncryptionProfileAlreadyExists",
        "The caller reference that you are using to create a field level encryption profile is "
        "associated with another field level encryption profile in your account.",
    ), f"a second profile with a used CallerReference answered {(code, message)!r}"
    listed = _profiles_named(cf, {first, second})
    assert [p["Id"] for p in listed] == [first_id], (
        f"after the replay the two names list {[(p['Name'] == first, p['Id'] == first_id) for p in listed]!r}"
        " (is-first-name, is-first-id) instead of only the first profile"
    )
    kept = cf.get_field_level_encryption_profile_config(Id=first_id)["FieldLevelEncryptionProfileConfig"]
    assert kept["Name"] == first and kept["CallerReference"] == ref, (
        "the refused replay changed the first profile's name or CallerReference"
    )

    fresh = cf.create_field_level_encryption_profile(
        FieldLevelEncryptionProfileConfig=_config(second, fresh_ref, key_id, ctx.unique_name("prov-"))
    )["FieldLevelEncryptionProfile"]
    second_id = fresh["Id"]
    ctx.on_cleanup(_drop(
        lambda: cf.get_field_level_encryption_profile(Id=second_id),
        lambda e: cf.delete_field_level_encryption_profile(Id=second_id, IfMatch=e),
        "NoSuchFieldLevelEncryptionProfile",
    ))
    assert second_id != first_id, "the fresh CallerReference returned the first profile"
    got = cf.get_field_level_encryption_profile(Id=second_id)["FieldLevelEncryptionProfile"]
    cfg = got["FieldLevelEncryptionProfileConfig"]
    assert (cfg["Name"], cfg["CallerReference"]) == (second, fresh_ref), (
        "the profile made with a fresh CallerReference reads back another name or reference"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
