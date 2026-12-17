"""list-resources-of-acmpca-permission-refused-as-unsupported."""
from __future__ import annotations

import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-of-acmpca-permission-refused-as-unsupported"
GROUP = "unsupported-action"
SERVICES = ["cloudcontrol"]

PERMISSION_TYPE = "AWS::ACMPCA::Permission"
AUTHORITY_TYPE = "AWS::ACMPCA::CertificateAuthority"
PRINCIPAL = "acm.amazonaws.com"


def _refused(request):
    """The (code, message) pair ``request`` is refused with; a request that succeeds fails here."""
    try:
        reply = request()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    reply.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, got a successful reply {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::ACMPCA::Permission can be neither listed nor updated through Cloud Control, with or
    without a resource model naming its CA, while the certificate authority type lists.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    cc = ctx.client("cloudcontrol")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    authority = f"arn:{partition}:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"

    # Positive control: ListResources serves the type the permission attaches to.
    page = cc.list_resources(TypeName=AUTHORITY_TYPE, MaxResults=10)
    assert page["TypeName"] == AUTHORITY_TYPE, f"the list echoed TypeName {page['TypeName']!r}"
    rows = page["ResourceDescriptions"]
    assert isinstance(rows, list) and len(rows) <= 10, (
        f"a MaxResults=10 page held {rows!r}, expected a list of at most 10"
    )
    shape = rf"arn:{re.escape(partition)}:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    foreign = [r for r in rows if not re.fullmatch(shape, r["Identifier"])]
    assert not foreign, f"{len(foreign)} listed identifier(s) are not certificate authorities of this account"

    expected_list = ("UnsupportedActionException",
                     f"Resource type {PERMISSION_TYPE} does not support LIST action")
    bare = _refused(lambda: cc.list_resources(TypeName=PERMISSION_TYPE))
    assert bare == expected_list, f"listing permissions answered {bare!r}, expected {expected_list!r}"

    scoped = _refused(lambda: cc.list_resources(
        TypeName=PERMISSION_TYPE, ResourceModel=json.dumps({"CertificateAuthorityArn": authority})))
    assert scoped == expected_list, (
        f"listing the permissions of one CA answered {scoped!r}, expected {expected_list!r}"
    )

    expected_update = ("UnsupportedActionException",
                       f"Resource type {PERMISSION_TYPE} does not support UPDATE action")
    patch = json.dumps([{"op": "replace", "path": "/Actions", "value": ["IssueCertificate"]}])
    update = _refused(lambda: cc.update_resource(
        TypeName=PERMISSION_TYPE, Identifier=f"{authority}|{PRINCIPAL}", PatchDocument=patch))
    assert update == expected_update, (
        f"updating a permission answered {update!r}, expected {expected_update!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
