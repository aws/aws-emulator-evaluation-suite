"""create-ca-crl-custom-path-grammar-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ca-crl-custom-path-grammar-rejected"
GROUP = "validation"
SERVICES = ["acm-pca"]

# CrlPathString, as the service quotes it back: one "/" alone, or slash-separated segments with
# no leading, trailing or doubled slash.
_PATH_PATTERN = (
    "(/|[-a-zA-Z0-9;?:@&=+$,%_.!~*()']+(/[-a-zA-Z0-9;?:@&=+$,%_.!~*()']+)*)"
)
# A key in the reserved namespace: a request that passes model validation stops here, so no
# authority is ever created by the legal neighbours.
_GUARD_TAG = {"Key": "aws:crl-path-guard", "Value": "refused"}
_GUARD_MESSAGE = (
    "Tags starting with 'aws' are categorized as AWS internal tags and cannot be used "
    "for tagging in ACM Private CA service."
)


def _retire(pca, arn: str, ctx) -> None:
    """Delete an authority a create unexpectedly made, once it has left CREATING."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    status = None
    while time.monotonic() < deadline:
        try:
            status = pca.describe_certificate_authority(
                CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status != "CREATING":
            break
        time.sleep(2)
    if status == "DELETED":
        return
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


def _refused(ctx, pca, request: dict) -> tuple:
    """(code, message) of the refusal; an accepted create is scheduled for deletion and raises."""
    try:
        made = pca.create_certificate_authority(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = made["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire(pca, a, ctx))
    raise AssertionError(f"the create was expected to be refused but returned an ARN of length {len(arn)}")


def _request(common_name: str, custom_path: str) -> dict:
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": common_name},
        },
        "CertificateAuthorityType": "ROOT",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
        "RevocationConfiguration": {
            "CrlConfiguration": {"Enabled": False, "CustomPath": custom_path},
        },
        "Tags": [{"Key": "sim2real", "Value": CHECK}, _GUARD_TAG],
    }


def _subject_names(pca) -> set:
    """Every subject CommonName among the account's authorities, every page read."""
    names = set()
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for ca in page["CertificateAuthorities"]:
            name = ca.get("CertificateAuthorityConfiguration", {}).get("Subject", {}).get("CommonName")
            if name:
                names.add(name)
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CRL CustomPath with a leading, trailing or doubled slash or a space is refused by its
    pattern, while "/" alone and a plain two-segment path clear it and are refused only for the
    reserved tag key; no refused create leaves a CA.
    """
    pca = ctx.client("acm-pca", config=Config(parameter_validation=False))
    stem = ctx.unique_name("sim2real-crlpath-").rstrip("-")

    off_grammar = {
        "leading": "/crl/root",
        "doubled": "crl//root",
        "trailing": "crl/root/",
        "space": "crl root",
    }
    sent = []
    for label, path in off_grammar.items():
        name = f"{stem}-{label}"
        sent.append(name)
        code, message = _refused(ctx, pca, _request(name, path))
        assert code == "ValidationException", f"CustomPath {path!r} was refused with {code!r}"
        assert message == (
            "1 validation error detected: Value at "
            "'revocationConfiguration.crlConfiguration.customPath' failed to satisfy constraint: "
            f"Member must satisfy regular expression pattern: {_PATH_PATTERN}"
        ), f"CustomPath {path!r} refusal message was {message!r}"

    # Legal neighbours clear the path grammar and are refused only for the reserved tag key.
    for label, path in {"root": "/", "plain": "crl/root"}.items():
        name = f"{stem}-{label}"
        sent.append(name)
        code, message = _refused(ctx, pca, _request(name, path))
        assert code == "InvalidTagException", (
            f"CustomPath {path!r} is inside the grammar but the create was refused with {code!r}: "
            f"{message!r}"
        )
        assert message == _GUARD_MESSAGE, f"CustomPath {path!r} guard message was {message!r}"

    present = _subject_names(pca) & set(sent)
    assert not present, f"refused creates still left authorities named {sorted(present)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
