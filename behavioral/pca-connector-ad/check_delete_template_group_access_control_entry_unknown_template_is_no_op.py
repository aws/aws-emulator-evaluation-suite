"""delete-template-group-access-control-entry-unknown-template-is-no-op."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-template-group-access-control-entry-unknown-template-is-no-op"
GROUP = "idempotency"
SERVICES = ["pca-connector-ad"]

_CALLER = re.compile(r"^arn:(aws[a-z-]*):(?:iam|sts)::(\d{12}):.+$")
# An illustrative domain-group SID: S-1-5-21, three sub-authorities and a relative id.
_GROUP_SID = "S-1-5-21-2718281828-3141592653-1618033988-2207"


def _refusal(call):
    """(code, message, ResourceId, ResourceType) of the error ``call`` raises; success raises."""
    try:
        answer = call()
    except ClientError as exc:
        body = exc.response
        return (body["Error"].get("Code"), body["Error"].get("Message"),
                body.get("ResourceId"), body.get("ResourceType"))
    raise AssertionError(f"read of an entry on an unknown template was accepted: {answer!r}")


def _empty_success(answer) -> None:
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    extra = sorted(k for k in answer if k != "ResponseMetadata")
    assert (status, extra) == (200, []), f"delete answered status {status!r} with members {extra!r}"


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTemplateGroupAccessControlEntry is idempotent: on a template that does not exist it
    answers an empty 200 every time, and a later read of that entry is still refused 404.

    Reference: https://docs.aws.amazon.com/pca-connector-ad/latest/APIReference/API_DeleteTemplateGroupAccessControlEntry.html
    """
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    shape = _CALLER.match(caller)
    assert shape, f"caller ARN does not have the IAM/STS ARN shape: {caller!r}"
    partition, account = shape.group(1), shape.group(2)
    pcad = ctx.client("pca-connector-ad")

    connector = f"arn:{partition}:pca-connector-ad:{ctx.region}:{account}:connector/{uuid.uuid4()}"
    template = f"{connector}/template/{uuid.uuid4()}"

    _empty_success(pcad.delete_template_group_access_control_entry(
        TemplateArn=template, GroupSecurityIdentifier=_GROUP_SID))
    _empty_success(pcad.delete_template_group_access_control_entry(
        TemplateArn=template, GroupSecurityIdentifier=_GROUP_SID))

    want = ("ResourceNotFoundException", f"Template was not found: {template}.", template, "Template")
    entry = _refusal(lambda: pcad.get_template_group_access_control_entry(
        TemplateArn=template, GroupSecurityIdentifier=_GROUP_SID))
    assert entry == want, f"reading the entry after the deletes answered {entry!r}, expected {want!r}"

    listing = _refusal(lambda: pcad.list_template_group_access_control_entries(TemplateArn=template))
    assert listing == want, f"listing entries after the deletes answered {listing!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
