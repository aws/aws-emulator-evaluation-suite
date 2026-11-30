"""generate-random-in-unknown-custom-key-store-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generate-random-in-unknown-custom-key-store-rejected"
GROUP = "custom-key-store"
SERVICES = ["kms"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GenerateRandom serves bytes from the default key store but refuses a custom key store id that
    names no store with CustomKeyStoreNotFoundException and an empty message, as DescribeCustomKeyStores does.
    """
    kms = ctx.client("kms")
    store = "cks-" + uuid.uuid4().hex[:17]

    first = kms.generate_random(NumberOfBytes=48)["Plaintext"]
    second = kms.generate_random(NumberOfBytes=48)["Plaintext"]
    assert len(first) == 48 and len(second) == 48, (
        f"GenerateRandom(48) returned {len(first)} and {len(second)} bytes"
    )
    assert first != second, "two GenerateRandom calls returned the same 48 bytes"

    refused = _refusal(lambda: kms.generate_random(NumberOfBytes=48, CustomKeyStoreId=store))
    assert refused == ("CustomKeyStoreNotFoundException", ""), (
        f"GenerateRandom in a custom key store that does not exist answered {refused!r}"
    )

    lookup = _refusal(lambda: kms.describe_custom_key_stores(CustomKeyStoreId=store))
    assert lookup == ("CustomKeyStoreNotFoundException", ""), (
        f"DescribeCustomKeyStores for the same id answered {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
