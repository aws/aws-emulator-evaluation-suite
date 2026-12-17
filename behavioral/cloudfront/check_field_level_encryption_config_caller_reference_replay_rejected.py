"""field-level-encryption-config-caller-reference-replay-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "field-level-encryption-config-caller-reference-replay-rejected"
GROUP = "field-level-encryption"
SERVICES = ["cloudfront"]


def _assert_id(value, what: str) -> None:
    """An id CloudFront mints for a key, profile or config is uppercase alphanumeric."""
    assert isinstance(value, str) and re.fullmatch(r"[A-Z0-9]{8,32}", value), (
        f"the {what} was created with an id of {len(str(value))} characters, "
        "not an uppercase alphanumeric id"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _public_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def _fle_config(ref: str, profile_id: str) -> dict:
    return {
        "CallerReference": ref,
        "Comment": "sim2real caller reference replay",
        "ContentTypeProfileConfig": {
            "ForwardWhenContentTypeIsUnknown": True,
            "ContentTypeProfiles": {"Quantity": 1, "Items": [{
                "Format": "URLEncoded",
                "ProfileId": profile_id,
                "ContentType": "application/x-www-form-urlencoded",
            }]},
        },
        "QueryArgProfileConfig": {
            "ForwardWhenQueryArgProfileIsUnknown": True,
            "QueryArgProfiles": {"Quantity": 0},
        },
    }


def _refusal(fn) -> tuple[str, int, str]:
    """The (code, status, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the create was expected to be refused, but it returned {result!r}")


def _configs_using(cf, profile_id: str) -> list[str]:
    """Ids of every field-level encryption config whose content-type mapping names the profile."""
    ids: list[str] = []
    kwargs: dict = {}
    while True:
        page = cf.list_field_level_encryption_configs(**kwargs)["FieldLevelEncryptionList"]
        for item in page.get("Items") or []:
            profiles = item.get("ContentTypeProfileConfig", {}).get("ContentTypeProfiles", {})
            if any(p.get("ProfileId") == profile_id for p in profiles.get("Items") or []):
                ids.append(item["Id"])
        marker = page.get("NextMarker")
        if not marker:
            return ids
        kwargs["Marker"] = marker


def _settled_listing(cf, profile_id: str, want: set[str], budget_s: float = 60.0) -> list[str]:
    """The listing of configs mapping the profile, re-read until it holds ``want`` or time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _configs_using(cf, profile_id)
        if set(ids) >= want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _delete_config(cf, config_id: str) -> None:
    etag = cf.get_field_level_encryption_config(Id=config_id)["ETag"]
    cf.delete_field_level_encryption_config(Id=config_id, IfMatch=etag)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFieldLevelEncryptionConfig refuses a replay of an identical request by its CallerReference
    with 409 and leaves the first config untouched; the same content under a new reference is created.
    """
    cf = ctx.client("cloudfront")
    base = ctx.unique_name("sim2real-cffle-ref-")

    key_id = cf.create_public_key(PublicKeyConfig={
        "CallerReference": f"{base}-key", "Name": f"{base}-key", "EncodedKey": _public_pem(),
        "Comment": "sim2real field-level encryption key",
    })["PublicKey"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_public_key(Id=key_id, IfMatch=cf.get_public_key(Id=key_id)["ETag"]),
        "NoSuchPublicKey"))
    _assert_id(key_id, "public key")

    profile_id = cf.create_field_level_encryption_profile(FieldLevelEncryptionProfileConfig={
        "Name": f"{base}-profile", "CallerReference": f"{base}-profile",
        "Comment": "sim2real field-level encryption profile",
        "EncryptionEntities": {"Quantity": 1, "Items": [{
            "PublicKeyId": key_id, "ProviderId": "sim2real-provider",
            "FieldPatterns": {"Quantity": 1, "Items": ["CardNumber"]},
        }]},
    })["FieldLevelEncryptionProfile"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_field_level_encryption_profile(
            Id=profile_id, IfMatch=cf.get_field_level_encryption_profile(Id=profile_id)["ETag"]),
        "NoSuchFieldLevelEncryptionProfile"))
    _assert_id(profile_id, "field-level encryption profile")

    first_ref = f"{base}-cfg"
    first = cf.create_field_level_encryption_config(
        FieldLevelEncryptionConfig=_fle_config(first_ref, profile_id))
    first_id = first["FieldLevelEncryption"]["Id"]
    ctx.on_cleanup(_teardown(lambda c=first_id: _delete_config(cf, c),
                             "NoSuchFieldLevelEncryptionConfig"))
    _assert_id(first_id, "first config")
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"the first create answered {first['ResponseMetadata']['HTTPStatusCode']!r}, expected 201"
    )

    got = _refusal(lambda: cf.create_field_level_encryption_config(
        FieldLevelEncryptionConfig=_fle_config(first_ref, profile_id)))
    want = ("FieldLevelEncryptionConfigAlreadyExists", 409,
            "The caller reference that you are using to create a field level encryption config is "
            "associated with another field level encryption config in your account.")
    assert got == want, f"replaying the identical create gave {got!r}, expected {want!r}"

    held = cf.get_field_level_encryption_config(Id=first_id)
    assert held["ETag"] == first["ETag"], (
        "the refused replay changed the first config's version: "
        f"ETag still the created one? {held['ETag'] == first['ETag']}"
    )
    assert held["FieldLevelEncryptionConfig"]["CallerReference"] == first_ref, (
        f"the first config now carries CallerReference "
        f"{held['FieldLevelEncryptionConfig']['CallerReference']!r}"
    )
    using = _settled_listing(cf, profile_id, {first_id})
    assert using == [first_id], (
        f"after the refused replay exactly one config may map the profile; found {len(using)}"
    )

    fresh = cf.create_field_level_encryption_config(
        FieldLevelEncryptionConfig=_fle_config(f"{base}-cfg2", profile_id))
    fresh_id = fresh["FieldLevelEncryption"]["Id"]
    ctx.on_cleanup(_teardown(lambda c=fresh_id: _delete_config(cf, c),
                             "NoSuchFieldLevelEncryptionConfig"))
    _assert_id(fresh_id, "fresh config")
    assert fresh_id != first_id, "a fresh CallerReference returned the first config's id"
    using = _settled_listing(cf, profile_id, {first_id, fresh_id})
    assert sorted(using) == sorted([first_id, fresh_id]), (
        f"with a fresh CallerReference the identical content is a second config; {len(using)} map the profile"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
