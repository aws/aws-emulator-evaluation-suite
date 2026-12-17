"""list-resources-of-certificate-authority-activation-refused-as-unsupported."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-of-certificate-authority-activation-refused-as-unsupported"
GROUP = "handlers"
SERVICES = ["cloudcontrol"]

ACTIVATION = "AWS::ACMPCA::CertificateAuthorityActivation"
AUTHORITY = "AWS::ACMPCA::CertificateAuthority"


def _refused(call):
    """``(code, message)`` of the error ``call`` raises; a call that answers raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _handlers(cfn, type_name):
    """The handler names the registry schema of ``type_name`` declares."""
    schema = json.loads(cfn.describe_type(Type="RESOURCE", TypeName=type_name)["Schema"])
    return set(schema.get("handlers", {}))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResources is refused as unsupported for a type whose schema declares no list handler,
    while its read handler and a sibling type that declares one are still served.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/APIReference/API_ListResources.html
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")

    activation_handlers = _handlers(cfn, ACTIVATION)
    authority_handlers = _handlers(cfn, AUTHORITY)
    assert "read" in activation_handlers and "list" not in activation_handlers, (
        f"{ACTIVATION} schema declares handlers {sorted(activation_handlers)!r}"
    )
    assert "list" in authority_handlers, (
        f"{AUTHORITY} schema declares handlers {sorted(authority_handlers)!r}"
    )

    # The sibling type with a list handler answers the same operation.
    listed = cc.list_resources(TypeName=AUTHORITY)
    assert listed.get("TypeName") == AUTHORITY, f"ListResources answered for {listed.get('TypeName')!r}"
    body = {k: v for k, v in listed.items() if k != "ResponseMetadata"}
    assert set(body) <= {"TypeName", "ResourceDescriptions", "NextToken"}, (
        f"ListResources of {AUTHORITY} carried undocumented keys: {sorted(body)!r}"
    )
    descriptions = listed.get("ResourceDescriptions")
    assert isinstance(descriptions, list), (
        f"ListResources of {AUTHORITY} carried no description list: {listed!r}"
    )
    authority_arn = re.compile(
        rf"arn:aws:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    )
    for row in descriptions:
        assert authority_arn.fullmatch(row.get("Identifier") or "") and isinstance(
            json.loads(row.get("Properties") or "null"), dict
        ), f"ListResources of {AUTHORITY} listed {row!r}"
    token = listed.get("NextToken")
    assert token is None or (isinstance(token, str) and token), (
        f"ListResources of {AUTHORITY} carried NextToken {token!r}"
    )

    got = _refused(lambda: cc.list_resources(TypeName=ACTIVATION))
    assert got == ("UnsupportedActionException",
                   f"Resource type {ACTIVATION} does not support LIST action"), (
        f"ListResources of {ACTIVATION} answered {got!r}"
    )

    # The refusal is specific to LIST: the type's read handler still runs, and reports not-found.
    absent_ca = (f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/"
                 "11111111-2222-3333-4444-555555555555")
    code, message = _refused(lambda: cc.get_resource(TypeName=ACTIVATION, Identifier=absent_ca))
    message = re.sub(r"RequestToken: [0-9a-f-]+\)$", "RequestToken: <token>)", message)
    assert (code, message) == (
        "ResourceNotFoundException",
        f"{ACTIVATION} Handler returned status FAILED: Resource of type '{ACTIVATION}' with "
        f"identifier '{absent_ca}' was not found. (HandlerErrorCode: NotFound, "
        "RequestToken: <token>)",
    ), f"GetResource of an absent activation answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
