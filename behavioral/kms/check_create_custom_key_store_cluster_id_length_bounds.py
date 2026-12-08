"""create-custom-key-store-cluster-id-length-bounds."""

from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-custom-key-store-cluster-id-length-bounds"
GROUP = "custom-key-stores"
SERVICES = ["kms"]

# A self-signed placeholder: the cluster lookup runs before the trust anchor is examined.
_ANCHOR = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBfTCCASOgAwIBAgIUQ2x1c3RlcklkQm91bmRzUHJvYmUwCgYIKoZIzj0EAwIw\n"
    "-----END CERTIFICATE-----\n"
)
_SHORTEST = "cluster-" + "bcdefghjkmn"
_LONGEST = "cluster-" + "bcdefghjkmnpqrst"


def _pattern_and_length(value: str, bound: str) -> str:
    return (
        f"2 validation errors detected: Value '{value}' at 'cloudHsmClusterId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: cluster-[2-7a-zA-Z]{11,16}; "
        f"Value '{value}' at 'cloudHsmClusterId' failed to satisfy constraint: Member must have "
        f"length {bound}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudHSM cluster ids of 19 and 24 characters pass validation and are answered as unknown
    clusters, ids of 18 and 25 characters are refused by the id's constraints, and no store exists.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateCustomKeyStore.html
    """
    assert (len(_SHORTEST), len(_LONGEST)) == (19, 24), "the bound ids have the wrong lengths"
    kms = ctx.client("kms", config=Config(parameter_validation=False))
    store_name = ctx.unique_name("sim2real-behav-kms-cks-")

    def refusal(cluster_id: str) -> tuple[str, str]:
        try:
            created = kms.create_custom_key_store(
                CustomKeyStoreName=store_name,
                CloudHsmClusterId=cluster_id,
                TrustAnchorCertificate=_ANCHOR,
                KeyStorePassword="kmsuser7pw",
            )
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "")
        store_id = created.get("CustomKeyStoreId")
        if store_id:
            ctx.on_cleanup(lambda sid=store_id: kms.delete_custom_key_store(CustomKeyStoreId=sid))
        raise AssertionError(f"cluster id {cluster_id!r} was accepted: {created!r}")

    for cluster_id in (_SHORTEST, _LONGEST):
        got = refusal(cluster_id)
        assert got == ("CloudHsmClusterNotFoundException", ""), (
            f"a {len(cluster_id)}-character cluster id must reach the cluster lookup, got {got!r}"
        )

    short = "cluster-" + "bcdefghjkm"
    got = refusal(short)
    assert got == ("ValidationException", _pattern_and_length(short, "greater than or equal to 19")), (
        f"an 18-character cluster id must fail its pattern and minimum length, got {got!r}"
    )

    long = _LONGEST + "u"
    got = refusal(long)
    assert got == ("ValidationException", _pattern_and_length(long, "less than or equal to 24")), (
        f"a 25-character cluster id must fail its pattern and maximum length, got {got!r}"
    )

    try:
        listed = kms.describe_custom_key_stores(CustomKeyStoreName=store_name)
    except ClientError as exc:
        err = exc.response["Error"]
        absent = (err["Code"], err.get("Message", ""))
    else:
        raise AssertionError(f"no store should carry the refused name, listed {listed!r}")
    assert absent == ("CustomKeyStoreNotFoundException", ""), (
        f"the refused creates must leave no store under their name, got {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
