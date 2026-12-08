"""update-template-group-access-control-entry-unknown-template-not-found."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-template-group-access-control-entry-unknown-template-not-found"
GROUP = "access-control"
SERVICES = ["pca-connector-ad"]

_GROUP_SID = "S-1-5-21-4000000001-4000000002-4000000003-1105"
_TEMPLATE_ARN_SHAPE = re.compile(
    r"^arn:[\w-]+:pca-connector-ad:[\w-]+:[0-9]+:connector/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    r"/template/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"
)


def _refusal(fn) -> dict:
    """The error body ``fn`` raises; a call that succeeds fails the check, quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _assert_template_not_found(answer: dict, template_arn: str, call: str) -> None:
    """The refusal is ResourceNotFoundException, HTTP 404, its message the not-found template around
    the requested template ARN."""
    code = answer["Error"]["Code"]
    assert code == "ResourceNotFoundException", f"{call} answered {code!r}, expected ResourceNotFoundException"
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 404, f"{call} refusal carried HTTP {status!r}, expected 404"
    message = answer["Error"].get("Message") or ""
    prefix, suffix = "Template was not found: ", "."
    masked = message.replace(template_arn, "<template-arn>")
    assert message.startswith(prefix) and message.endswith(suffix), (
        f"{call} refusal message reads {masked!r} with the template ARN masked, "
        f"expected {prefix + '<template-arn>' + suffix!r}"
    )
    assert message[len(prefix) : -len(suffix)] == template_arn, (
        f"{call} refusal message reads {masked!r}; it does not name the requested template ARN"
    )


def _owned_connector_arns(pca) -> set[str]:
    arns: set[str] = set()
    token = None
    while True:
        page = pca.list_connectors(**({"NextToken": token} if token else {}))
        arns.update(c["Arn"] for c in page["Connectors"])
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Updating an access control entry under a template that does not exist is refused as not found
    for that template, and neither the entry nor the template appears afterwards.

    Reference: https://docs.aws.amazon.com/pca-connector-ad/latest/APIReference/API_UpdateTemplateGroupAccessControlEntry.html
    """
    pca = ctx.client("pca-connector-ad")
    seed = ctx.unique_name("sim2real-ace-")
    connector_id = str(uuid.uuid5(uuid.NAMESPACE_URL, seed + "/connector"))
    template_id = str(uuid.uuid5(uuid.NAMESPACE_URL, seed + "/template"))
    connector_arn = (
        f"arn:aws:pca-connector-ad:{ctx.region}:{ctx.account}:connector/{connector_id}"
    )
    template_arn = f"{connector_arn}/template/{template_id}"
    assert _TEMPLATE_ARN_SHAPE.match(template_arn), (
        f"the template ARN built for the request does not match the modelled pattern: {template_arn!r}"
    )

    # Precondition: ListConnectors answers here and does not list the connector the ARN names.
    owned = _owned_connector_arns(pca)
    assert connector_arn not in owned, (
        f"ListConnectors already lists the connector the check made up ({len(owned)} connectors)"
    )

    answer = _refusal(
        lambda: pca.update_template_group_access_control_entry(
            TemplateArn=template_arn,
            GroupSecurityIdentifier=_GROUP_SID,
            GroupDisplayName="enrollment operators",
            AccessRights={"Enroll": "ALLOW", "AutoEnroll": "DENY"},
        )
    )
    _assert_template_not_found(answer, template_arn, "UpdateTemplateGroupAccessControlEntry")
    named = (answer.get("ResourceType"), answer.get("ResourceId"))
    assert named == ("Template", template_arn), (
        f"the refusal named resource {named!r}, expected ('Template', <the requested template ARN>)"
    )

    # The refused update must not have created the entry as an upsert.
    entry = _refusal(
        lambda: pca.get_template_group_access_control_entry(
            TemplateArn=template_arn, GroupSecurityIdentifier=_GROUP_SID
        )
    )
    _assert_template_not_found(entry, template_arn, "GetTemplateGroupAccessControlEntry")

    template = _refusal(lambda: pca.get_template(TemplateArn=template_arn))
    _assert_template_not_found(template, template_arn, "GetTemplate")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
