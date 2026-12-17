"""field-level-encryption-config-sixth-query-arg-mapping-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "field-level-encryption-config-sixth-query-arg-mapping-rejected"
GROUP = "limits"
SERVICES = ["cloudfront"]

# Fixed, non-adjustable quota on query argument profile mappings in one configuration.
_MAX_QUERY_ARG_MAPPINGS = 5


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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _rsa_public_pem() -> str:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def _drop(get, delete, ident: str) -> None:
    delete(Id=ident, IfMatch=get(Id=ident)["ETag"])


def _request(caller_ref: str, comment: str, profile_id: str, count: int) -> dict:
    return {
        "CallerReference": caller_ref,
        "Comment": comment,
        "QueryArgProfileConfig": {
            "ForwardWhenQueryArgProfileIsUnknown": False,
            "QueryArgProfiles": {
                "Quantity": count,
                "Items": [{"QueryArg": f"fle-arg-{n}", "ProfileId": profile_id} for n in range(count)],
            },
        },
        "ContentTypeProfileConfig": {
            "ForwardWhenContentTypeIsUnknown": False,
            "ContentTypeProfiles": {"Quantity": 0},
        },
    }


def _config_ids_with_comment(cf, comment: str) -> list:
    ids, marker = [], None
    while True:
        page = cf.list_field_level_encryption_configs(**({"Marker": marker} if marker else {}))
        listing = page["FieldLevelEncryptionList"]
        ids += [i["Id"] for i in listing.get("Items", []) if i.get("Comment") == comment]
        marker = listing.get("NextMarker")
        if not marker:
            return ids


def _listed_eventually(cf, comment: str, want: list, attempts: int = 10) -> list:
    """The ids listed with ``comment``, read until they equal ``want`` or the attempts run out."""
    seen = []
    for attempt in range(attempts):
        seen = _config_ids_with_comment(cf, comment)
        if seen == want:
            return seen
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A field-level encryption config with six query-argument profile mappings is refused and
    stores nothing; the same request with five, the documented maximum, is accepted.
    """
    cf = ctx.client("cloudfront")

    key_name = ctx.unique_name("sim2real-fleq-")
    key_id = cf.create_public_key(
        PublicKeyConfig={"CallerReference": key_name, "Name": key_name, "EncodedKey": _rsa_public_pem()}
    )["PublicKey"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop(cf.get_public_key, cf.delete_public_key, key_id), "NoSuchPublicKey"))

    profile_name = ctx.unique_name("sim2real-fleqp-")
    profile_id = cf.create_field_level_encryption_profile(
        FieldLevelEncryptionProfileConfig={
            "Name": profile_name,
            "CallerReference": profile_name,
            "EncryptionEntities": {
                "Quantity": 1,
                "Items": [
                    {
                        "PublicKeyId": key_id,
                        "ProviderId": "sim2real-provider",
                        "FieldPatterns": {"Quantity": 1, "Items": ["account*"]},
                    }
                ],
            },
        }
    )["FieldLevelEncryptionProfile"]["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: _drop(cf.get_field_level_encryption_profile, cf.delete_field_level_encryption_profile, profile_id),
            "NoSuchFieldLevelEncryptionProfile",
        )
    )

    caller_ref = ctx.unique_name("sim2real-fleqc-")
    comment = f"query-arg bound {caller_ref}"
    over = _MAX_QUERY_ARG_MAPPINGS + 1
    got = _refusal(
        lambda: cf.create_field_level_encryption_config(
            FieldLevelEncryptionConfig=_request(caller_ref, comment, profile_id, over)
        )
    )
    code, message = got
    assert code == "TooManyFieldLevelEncryptionQueryArgProfiles", f"{over} query-arg mappings drew {got!r}"
    assert message == (
        "Processing your request will cause you to exceed the maximum number of query arg profiles allowed"
        " in a field level encryption config."
    ), f"{over} query-arg mappings drew message {message!r}"
    stored = _config_ids_with_comment(cf, comment)
    assert stored == [], f"the refused create left config(s) {stored!r} listed"

    # The refused call kept no CallerReference: the same reference at the maximum is accepted.
    created = cf.create_field_level_encryption_config(
        FieldLevelEncryptionConfig=_request(caller_ref, comment, profile_id, _MAX_QUERY_ARG_MAPPINGS)
    )
    config_id = created["FieldLevelEncryption"]["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: _drop(cf.get_field_level_encryption_config, cf.delete_field_level_encryption_config, config_id),
            "NoSuchFieldLevelEncryptionConfig",
        )
    )
    read = cf.get_field_level_encryption_config(Id=config_id)["FieldLevelEncryptionConfig"]
    args = sorted(i["QueryArg"] for i in read["QueryArgProfileConfig"]["QueryArgProfiles"]["Items"])
    want = sorted(f"fle-arg-{n}" for n in range(_MAX_QUERY_ARG_MAPPINGS))
    assert args == want, f"the accepted config stored query args {args!r}, expected {want!r}"
    assert read["CallerReference"] == caller_ref, (
        f"the accepted config stored CallerReference {read['CallerReference']!r}, expected {caller_ref!r}"
    )
    listed = _listed_eventually(cf, comment, [config_id])
    assert listed == [config_id], f"listing by comment shows {listed!r}, expected only {config_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
