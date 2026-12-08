"""connect-custom-key-store-id-length-bounds."""

from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connect-custom-key-store-id-length-bounds"
GROUP = "custom-key-stores"
SERVICES = ["kms"]

# A 64-character id: the longest the member allows, and one no key store is ever given.
_AT_LIMIT = "cks-" + "0123456789abcdef" * 3 + "0123456789ab"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected ConnectCustomKeyStore to be refused, it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 64-character custom key store id passes validation and is answered as not found,
    while a 65-character id and an empty id are refused by the id's length constraint.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_ConnectCustomKeyStore.html
    """
    assert len(_AT_LIMIT) == 64, f"the at-limit id is {len(_AT_LIMIT)} characters"
    kms = ctx.client("kms", config=Config(parameter_validation=False))

    at_limit = _refusal(lambda: kms.connect_custom_key_store(CustomKeyStoreId=_AT_LIMIT))
    assert at_limit == ("CustomKeyStoreNotFoundException", ""), (
        f"a 64-character id must reach the lookup and be answered as an unknown store "
        f"with no message, got {at_limit!r}"
    )

    over = _AT_LIMIT + "c"
    too_long = _refusal(lambda: kms.connect_custom_key_store(CustomKeyStoreId=over))
    assert too_long == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'customKeyStoreId' failed to satisfy "
        "constraint: Member must have length less than or equal to 64",
    ), f"a 65-character id must fail the length constraint, got {too_long!r}"

    empty = _refusal(lambda: kms.connect_custom_key_store(CustomKeyStoreId=""))
    assert empty == (
        "ValidationException",
        "2 validation errors detected: Value '' at 'customKeyStoreId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ^\\p{ASCII}+$; "
        "Value '' at 'customKeyStoreId' failed to satisfy constraint: Member must have "
        "length greater than or equal to 1",
    ), f"an empty id must fail the pattern and the minimum length, got {empty!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
