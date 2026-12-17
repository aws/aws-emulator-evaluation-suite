"""list-resources-of-acmpca-certificate-refused-as-unsupported."""
from __future__ import annotations

import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-of-acmpca-certificate-refused-as-unsupported"
GROUP = "unsupported-action"
SERVICES = ["cloudcontrol"]

CERT_TYPE = "AWS::ACMPCA::Certificate"
CA_TYPE = "AWS::ACMPCA::CertificateAuthority"


def _denial(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::ACMPCA::Certificate has no list or update handler: ListResources and UpdateResource are
    refused as unsupported, while the type still reads and its parent CA type still lists.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    cc = ctx.client("cloudcontrol")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    ca_arn = f"arn:{partition}:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"
    cert_arn = f"{ca_arn}/certificate/{uuid.uuid4().hex}"

    # Legal neighbour: the certificate authority type in the same namespace lists.
    listed = cc.list_resources(TypeName=CA_TYPE)
    assert listed["TypeName"] == CA_TYPE, f"ListResources echoed TypeName {listed['TypeName']!r}"
    descriptions = listed["ResourceDescriptions"]
    assert isinstance(descriptions, list), f"ResourceDescriptions is {descriptions!r}, not a list"
    ca_shape = rf"arn:{re.escape(partition)}:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    odd = [d["Identifier"] for d in descriptions if not re.fullmatch(ca_shape, d["Identifier"])]
    assert not odd, f"{len(odd)} listed certificate authority identifier(s) are not CA ARNs of this account"

    want_list = ("UnsupportedActionException", f"Resource type {CERT_TYPE} does not support LIST action")
    got = _denial(lambda: cc.list_resources(TypeName=CERT_TYPE))
    assert got == want_list, f"listing {CERT_TYPE} answered {got!r}, expected {want_list!r}"

    # Naming the parent CA in a resource model does not give the type a list handler.
    got = _denial(lambda: cc.list_resources(
        TypeName=CERT_TYPE, ResourceModel=json.dumps({"CertificateAuthorityArn": ca_arn})))
    assert got == want_list, f"listing {CERT_TYPE} under a CA answered {got!r}, expected {want_list!r}"

    patch = json.dumps([{"op": "replace", "path": "/ValidityNotBefore", "value": {"Type": "DAYS", "Value": 1}}])
    want_update = ("UnsupportedActionException", f"Resource type {CERT_TYPE} does not support UPDATE action")
    got = _denial(lambda: cc.update_resource(
        TypeName=CERT_TYPE, Identifier=f"{cert_arn}|{ca_arn}", PatchDocument=patch))
    assert got == want_update, f"updating a {CERT_TYPE} answered {got!r}, expected {want_update!r}"

    # The read handler exists: the same identifier reaches it and is reported absent.
    code, message = _denial(lambda: cc.get_resource(TypeName=CERT_TYPE, Identifier=f"{cert_arn}|{ca_arn}"))
    head = (f"{CERT_TYPE} Handler returned status FAILED: Resource of type '{CERT_TYPE}' with "
            f"identifier '{cert_arn}' was not found. (HandlerErrorCode: NotFound, RequestToken: ")
    assert code == "ResourceNotFoundException", f"reading an absent certificate answered code {code!r}"
    token = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(re.escape(head) + token + r"\)", message), (
        f"reading an absent certificate answered message {message!r}, expected {head!r}<request token>)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
