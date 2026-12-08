"""list-templates-unknown-connector-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-templates-unknown-connector-rejected"
GROUP = "not-found"
SERVICES = ["pca-connector-ad"]

_CALLER = re.compile(r"^arn:(aws[a-z-]*):(?:iam|sts)::(\d{12}):.+$")


def _refusal(call):
    """(code, message, ResourceId, ResourceType) of the error ``call`` raises; success raises."""
    try:
        answer = call()
    except ClientError as exc:
        body = exc.response
        return (body["Error"].get("Code"), body["Error"].get("Message"),
                body.get("ResourceId"), body.get("ResourceType"))
    raise AssertionError(f"call naming an unknown connector was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTemplates for a well-formed connector ARN the caller's account never created is
    refused 404 naming that connector, with or without a page size, as GetConnector refuses it.

    Reference: https://docs.aws.amazon.com/pca-connector-ad/latest/APIReference/API_ListTemplates.html
    """
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    shape = _CALLER.match(caller)
    assert shape, f"caller ARN does not have the IAM/STS ARN shape: {caller!r}"
    partition, account = shape.group(1), shape.group(2)
    pcad = ctx.client("pca-connector-ad")

    ghost = f"arn:{partition}:pca-connector-ad:{ctx.region}:{account}:connector/{uuid.uuid4()}"

    got = _refusal(lambda: pcad.list_templates(ConnectorArn=ghost))
    want = ("ResourceNotFoundException", f"Connector was not found: {ghost}.", ghost, "Connector")
    assert got == want, f"ListTemplates on an unknown connector answered {got!r}, expected {want!r}"

    paged = _refusal(lambda: pcad.list_templates(ConnectorArn=ghost, MaxResults=1))
    assert paged == want, f"with MaxResults=1 the refusal changed to {paged!r}, expected {want!r}"

    direct = _refusal(lambda: pcad.get_connector(ConnectorArn=ghost))
    assert direct == want, f"GetConnector on the same ARN answered {direct!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
