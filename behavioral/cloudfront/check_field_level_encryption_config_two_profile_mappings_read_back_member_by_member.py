"""field-level-encryption-config-two-profile-mappings-read-back-member-by-member."""
from __future__ import annotations

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "field-level-encryption-config-two-profile-mappings-read-back-member-by-member"
GROUP = "representation"
SERVICES = ["cloudfront"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pem_public_key() -> str:
    """A fresh 2048-bit RSA public key in PEM form, the size field-level encryption takes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def _delete_with_etag(get, delete, ident: str) -> None:
    delete(Id=ident, IfMatch=get(Id=ident)["ETag"])


def _profile(cf, ctx, key_id: str, pattern: str) -> str:
    name = ctx.unique_name("sim2real-flep-")
    created = cf.create_field_level_encryption_profile(
        FieldLevelEncryptionProfileConfig={
            "Name": name,
            "CallerReference": name,
            "Comment": "sim2real profile",
            "EncryptionEntities": {
                "Quantity": 1,
                "Items": [
                    {
                        "PublicKeyId": key_id,
                        "ProviderId": "sim2real-provider",
                        "FieldPatterns": {"Quantity": 1, "Items": [pattern]},
                    }
                ],
            },
        }
    )
    profile_id = created["FieldLevelEncryptionProfile"]["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda pid=profile_id: _delete_with_etag(
                cf.get_field_level_encryption_profile, cf.delete_field_level_encryption_profile, pid
            ),
            "NoSuchFieldLevelEncryptionProfile",
        )
    )
    return profile_id


def _qa_items(cfg: dict) -> list:
    return sorted(
        ((i["QueryArg"], i["ProfileId"]) for i in cfg["QueryArgProfileConfig"]["QueryArgProfiles"]["Items"]),
    )


def _ct_items(cfg: dict) -> list:
    return sorted(
        (i["Format"], i.get("ProfileId"), i["ContentType"])
        for i in cfg["ContentTypeProfileConfig"]["ContentTypeProfiles"]["Items"]
    )


def _config(caller_ref: str, comment: str, card: str, ssn: str, qa_forward: bool, ct_forward: bool) -> dict:
    return {
        "CallerReference": caller_ref,
        "Comment": comment,
        "QueryArgProfileConfig": {
            "ForwardWhenQueryArgProfileIsUnknown": qa_forward,
            "QueryArgProfiles": {
                "Quantity": 2,
                "Items": [
                    {"QueryArg": "pay-card", "ProfileId": card},
                    {"QueryArg": "pay-ssn", "ProfileId": ssn},
                ],
            },
        },
        "ContentTypeProfileConfig": {
            "ForwardWhenContentTypeIsUnknown": ct_forward,
            "ContentTypeProfiles": {
                "Quantity": 1,
                "Items": [
                    {"Format": "URLEncoded", "ProfileId": card, "ContentType": "application/x-www-form-urlencoded"}
                ],
            },
        },
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A field-level encryption config mapping two query arguments and one content type to two
    profiles reads back through both Get operations with its mappings as created, and its stored
    query-argument forward flag equal to its content-type forward flag."""
    cf = ctx.client("cloudfront")

    key_name = ctx.unique_name("sim2real-flek-")
    key = cf.create_public_key(
        PublicKeyConfig={
            "CallerReference": key_name,
            "Name": key_name,
            "EncodedKey": _pem_public_key(),
            "Comment": "sim2real key",
        }
    )
    key_id = key["PublicKey"]["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_with_etag(cf.get_public_key, cf.delete_public_key, key_id),
            "NoSuchPublicKey",
        )
    )

    card_profile = _profile(cf, ctx, key_id, "card*")
    ssn_profile = _profile(cf, ctx, key_id, "ssn")
    assert card_profile != ssn_profile, f"two creates returned one profile id {card_profile!r}"

    want_qa = sorted([("pay-card", card_profile), ("pay-ssn", ssn_profile)])
    want_ct = [("URLEncoded", card_profile, "application/x-www-form-urlencoded")]
    # The stored ForwardWhenQueryArgProfileIsUnknown follows the config's
    # ForwardWhenContentTypeIsUnknown, whatever the create sent for it: two configs send the
    # two flags opposite ways round.
    for qa_sent, ct_sent in ((True, False), (False, True)):
        caller_ref = ctx.unique_name("sim2real-flec-")
        comment = f"two mappings {caller_ref}"
        created = cf.create_field_level_encryption_config(
            FieldLevelEncryptionConfig=_config(caller_ref, comment, card_profile, ssn_profile, qa_sent, ct_sent)
        )
        config_id = created["FieldLevelEncryption"]["Id"]
        ctx.on_cleanup(
            _teardown(
                lambda cid=config_id: _delete_with_etag(
                    cf.get_field_level_encryption_config, cf.delete_field_level_encryption_config, cid
                ),
                "NoSuchFieldLevelEncryptionConfig",
            )
        )

        full = cf.get_field_level_encryption(Id=config_id)
        bare = cf.get_field_level_encryption_config(Id=config_id)
        assert full["FieldLevelEncryption"]["Id"] == config_id, (
            f"GetFieldLevelEncryption returned Id {full['FieldLevelEncryption']['Id']!r}, expected {config_id!r}"
        )
        for label, cfg in (
            ("GetFieldLevelEncryption", full["FieldLevelEncryption"]["FieldLevelEncryptionConfig"]),
            ("GetFieldLevelEncryptionConfig", bare["FieldLevelEncryptionConfig"]),
        ):
            assert cfg["CallerReference"] == caller_ref, (
                f"{label} CallerReference {cfg['CallerReference']!r}, expected {caller_ref!r}"
            )
            assert cfg["Comment"] == comment, f"{label} Comment {cfg['Comment']!r}, expected {comment!r}"
            qa = cfg["QueryArgProfileConfig"]
            assert qa["ForwardWhenQueryArgProfileIsUnknown"] is ct_sent, (
                f"{label} ForwardWhenQueryArgProfileIsUnknown {qa['ForwardWhenQueryArgProfileIsUnknown']!r} "
                f"after a create sending {qa_sent!r} beside ForwardWhenContentTypeIsUnknown {ct_sent!r}; "
                f"expected {ct_sent!r}"
            )
            assert qa["QueryArgProfiles"]["Quantity"] == 2, (
                f"{label} QueryArgProfiles Quantity {qa['QueryArgProfiles']['Quantity']!r}, expected 2"
            )
            assert _qa_items(cfg) == want_qa, (
                f"{label} query-arg mappings {_qa_items(cfg)!r}, expected {want_qa!r}"
            )
            ct = cfg["ContentTypeProfileConfig"]
            assert ct["ForwardWhenContentTypeIsUnknown"] is ct_sent, (
                f"{label} ForwardWhenContentTypeIsUnknown {ct['ForwardWhenContentTypeIsUnknown']!r}, "
                f"expected {ct_sent!r}"
            )
            assert ct["ContentTypeProfiles"]["Quantity"] == 1, (
                f"{label} ContentTypeProfiles Quantity {ct['ContentTypeProfiles']['Quantity']!r}, expected 1"
            )
            assert _ct_items(cfg) == want_ct, (
                f"{label} content-type mappings {_ct_items(cfg)!r}, expected {want_ct!r}"
            )

        assert bare["ETag"] == created["ETag"], (
            f"GetFieldLevelEncryptionConfig ETag {bare['ETag']!r} differs from the create's {created['ETag']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
