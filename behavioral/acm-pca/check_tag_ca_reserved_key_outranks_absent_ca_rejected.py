"""tag-ca-reserved-key-outranks-absent-ca-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-ca-reserved-key-outranks-absent-ca-rejected"
GROUP = "precedence"
SERVICES = ["acm-pca"]

_MISSING = ("ResourceNotFoundException", "Could not find specified CA")
_RESERVED = (
    "InvalidTagException",
    "Tags starting with 'aws' are categorized as AWS internal tags and cannot be used "
    "for tagging in ACM Private CA service.",
)


def _answer(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; a call that succeeds on a CA nobody made fails."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"a call naming an absent CA succeeded with keys {sorted(out)!r}")


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagCertificateAuthority with a reserved 'aws:' key on an absent CA is refused with
    InvalidTagException before the CA is looked up; the ResourceNotFoundException the absent CA
    draws loses, and answers once the key is a customer one.
    """
    pca = ctx.client("acm-pca")
    arn = f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"

    both = _answer(lambda: pca.tag_certificate_authority(
        CertificateAuthorityArn=arn, Tags=[{"Key": "aws:stage", "Value": "blue"}]))
    assert both == _RESERVED, f"a reserved key on an absent CA drew {both!r}, expected {_RESERVED!r}"

    key_fixed = _answer(lambda: pca.tag_certificate_authority(
        CertificateAuthorityArn=arn, Tags=[{"Key": "stage", "Value": "blue"}]))
    assert key_fixed == _MISSING, (
        f"the same call with a customer tag key drew {key_fixed!r}, expected {_MISSING!r}"
    )

    listed = _answer(lambda: pca.list_tags(CertificateAuthorityArn=arn))
    assert listed == _MISSING, f"ListTags of the absent CA drew {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
