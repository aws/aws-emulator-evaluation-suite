"""import-key-cryptogram-unissued-token-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-key-cryptogram-unissued-token-rejected"
GROUP = "import-token"
SERVICES = ["payment-cryptography"]

_ATTRIBUTES = {
    "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
    "KeyClass": "SYMMETRIC_KEY",
    "KeyAlgorithm": "AES_128",
    "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
}
# The integer 1 as a 2048-bit RSA block: below every modulus, and never a valid OAEP encoding.
_UNWRAPPABLE = "00" * 255 + "01"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message, response)`` of a refused call; an accepted call raises with its result."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message", ""), exc.response
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportKey of a key cryptogram under an import token never issued is refused with
    ResourceNotFoundException on ImportToken; under an issued token it gets past to the cryptogram.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_ImportKey.html
    """
    pc = ctx.client("payment-cryptography")
    issued = pc.get_parameters_for_import(KeyMaterialType="KEY_CRYPTOGRAM", WrappingKeyAlgorithm="RSA_2048")
    issued_token = issued["ImportToken"]
    assert isinstance(issued_token, str) and re.fullmatch(r"import-token-[0-9a-zA-Z]{16,64}", issued_token), (
        f"GetParametersForImport returned ImportToken {issued_token!r}, not of the form import-token-*"
    )
    unissued_token = f"import-token-{ctx.unique_name('')}{ctx.unique_name('')}"
    assert issued_token != unissued_token, "the never-issued token equals the issued one"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    def attempt(token: str):
        made = pc.import_key(
            KeyMaterial={
                "KeyCryptogram": {
                    "KeyAttributes": _ATTRIBUTES,
                    "Exportable": False,
                    "WrappedKeyCryptogram": _UNWRAPPABLE,
                    "ImportToken": token,
                    "WrappingSpec": "RSA_OAEP_SHA_256",
                }
            },
            Tags=tag,
        )
        arn = made["Key"]["KeyArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3),
                                 "ResourceNotFoundException"))
        return made

    # Control: with the issued token the request reaches the cryptogram, which cannot be unwrapped.
    code, message, _ = _refusal(lambda: attempt(issued_token))
    assert (code, message) == ("ValidationException", "KeyBlock data in the imported payload is invalid."), (
        f"ImportKey under the issued token answered {(code, message)!r}"
    )

    code, message, response = _refusal(lambda: attempt(unissued_token))
    assert (code, message) == ("ResourceNotFoundException", ""), (
        f"ImportKey under a token never issued answered {(code, message)!r}"
    )
    # The refusal names the member that matched nothing, not the token value.
    assert response.get("ResourceId") == "ImportToken", (
        f"the refusal named ResourceId {response.get('ResourceId')!r}, not the ImportToken member"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
