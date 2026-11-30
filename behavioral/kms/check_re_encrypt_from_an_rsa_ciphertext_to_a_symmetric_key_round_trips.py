"""re-encrypt-from-an-rsa-ciphertext-to-a-symmetric-key-round-trips."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "re-encrypt-from-an-rsa-ciphertext-to-a-symmetric-key-round-trips"
GROUP = "encryption"
SERVICES = ["kms"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ReEncrypt with SourceKeyId and SourceEncryptionAlgorithm moves a ciphertext made under an
    RSA key to a symmetric key, and the result decrypts to the original plaintext.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html
    """
    kms = ctx.client("kms")
    rsa = kms.create_key(KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT",
                         Description=ctx.unique_name("sim2real-behav-reencrsa-"))["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=rsa["KeyId"], PendingWindowInDays=7))
    sym = kms.create_key(Description=ctx.unique_name("sim2real-behav-reencsym-"))["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=sym["KeyId"], PendingWindowInDays=7))

    plaintext = b"sim2real re-encrypt from rsa"
    blob = kms.encrypt(KeyId=rsa["KeyId"], Plaintext=plaintext,
                       EncryptionAlgorithm="RSAES_OAEP_SHA_256")["CiphertextBlob"]
    direct = kms.decrypt(CiphertextBlob=blob, KeyId=rsa["KeyId"],
                         EncryptionAlgorithm="RSAES_OAEP_SHA_256")["Plaintext"]
    assert direct == plaintext, f"the RSA ciphertext decrypts to {direct!r}"

    moved = kms.re_encrypt(
        CiphertextBlob=blob, SourceKeyId=rsa["KeyId"],
        SourceEncryptionAlgorithm="RSAES_OAEP_SHA_256", DestinationKeyId=sym["KeyId"],
    )
    assert moved["SourceKeyId"] == rsa["Arn"], f"SourceKeyId {moved['SourceKeyId']!r}"
    assert moved["KeyId"] == sym["Arn"], f"KeyId {moved['KeyId']!r}"
    assert moved["SourceEncryptionAlgorithm"] == "RSAES_OAEP_SHA_256", moved
    assert moved["DestinationEncryptionAlgorithm"] == "SYMMETRIC_DEFAULT", moved
    back = kms.decrypt(CiphertextBlob=moved["CiphertextBlob"])
    assert back["Plaintext"] == plaintext and back["KeyId"] == sym["Arn"], (
        f"the re-encrypted blob decrypts to {back['Plaintext']!r} under {back['KeyId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
