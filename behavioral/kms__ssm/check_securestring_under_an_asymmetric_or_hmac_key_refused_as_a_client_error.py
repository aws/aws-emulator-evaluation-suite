"""securestring-under-an-asymmetric-or-hmac-key-refused-as-a-client-error."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "securestring-under-an-asymmetric-or-hmac-key-refused-as-a-client-error"
GROUP = "encryption"
SERVICES = ["kms", "ssm"]

#: PutParameter SecureString naming a key that cannot do symmetric encryption/decryption.
_INVALID_KEY = ("InvalidKeyId", "Invalid keyId.")
_CONTROL_VALUE = "sim2real-behav-ssmasym-plaintext"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Parameter Store encrypts a SecureString only under a symmetric encryption KMS key:
    PutParameter naming an RSA or an HMAC key is refused and writes no parameter.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    """
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")

    # Positive control: the identical call under a symmetric key succeeds and decrypts back.
    sym_key = kms.create_key(
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Description=ctx.unique_name("sim2real-behav-ssmasym-sym-"),
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=sym_key["KeyId"], PendingWindowInDays=7))
    sym_name = "/" + ctx.unique_name("sim2real-behav-ssmasym-sym-")
    ctx.on_cleanup(lambda: ssm.delete_parameter(Name=sym_name))
    ssm.put_parameter(Name=sym_name, Value=_CONTROL_VALUE, Type="SecureString", KeyId=sym_key["Arn"])
    control = ssm.get_parameter(Name=sym_name, WithDecryption=True)["Parameter"]
    assert control["Value"] == _CONTROL_VALUE, (
        f"PutParameter SecureString under a symmetric key must decrypt back to the written "
        f"value; got {control['Value']!r}"
    )

    for spec, usage in (("RSA_2048", "ENCRYPT_DECRYPT"), ("HMAC_256", "GENERATE_VERIFY_MAC")):
        key = kms.create_key(
            KeySpec=spec, KeyUsage=usage, Description=ctx.unique_name("sim2real-behav-ssmasym-"),
        )["KeyMetadata"]
        ctx.on_cleanup(lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
        name = "/" + ctx.unique_name("sim2real-behav-ssmasym-")
        try:
            ssm.put_parameter(Name=name, Value="v", Type="SecureString", KeyId=key["Arn"])
        except ClientError as exc:
            err = exc.response["Error"]
            got = (err.get("Code"), err.get("Message"))
            assert got == _INVALID_KEY, (
                f"PutParameter SecureString under a {spec} key must fail with {_INVALID_KEY!r}; "
                f"got {got!r}"
            )
        else:
            raise AssertionError(f"PutParameter SecureString under a {spec} key succeeded")

        try:
            ssm.get_parameter(Name=name)
        except ClientError as exc:
            err = exc.response["Error"]
            # GetParameter answers a name that was never written with ParameterNotFound and an
            # empty message.
            got = (err.get("Code"), err.get("Message") or "")
            assert got == ("ParameterNotFound", ""), (
                f"the refused PutParameter must not have created {name!r}; GetParameter "
                f"answered {got!r}"
            )
        else:
            raise AssertionError(f"the refused PutParameter still created {name!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
