"""ops-item-related-items-invalid-parameter-rejected."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ops-item-related-items-invalid-parameter-rejected"
GROUP = "error-semantics"
SERVICES = ["ssm"]

_CODE = "OpsItemInvalidParameterException"
_TAIL = "; Proxy: null)"
_MISSING_ID = (
    "OpsItemId is required. (Service: AmazonSSM; Status Code: 400; "
    "Error Code: OpsItemInvalidParameterException; Request ID: "
)
_ID_WITH_ASSOCIATION = (
    "OpsItemId should only be used in combination of ResourceType filter key. (Service: AmazonSSM; "
    "Status Code: 400; Error Code: OpsItemInvalidParameterException; Request ID: "
)
_BAD_TOKEN = (
    "NextToken is invalid. (Service: AmazonSSM; Status Code: 400; "
    "Error Code: OpsItemInvalidParameterException; Request ID: "
)
_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refused(fn):
    """(HTTP status, error code, ParameterNames, message) of a refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        resp = exc.response
        return (
            resp["ResponseMetadata"]["HTTPStatusCode"],
            resp["Error"].get("Code"),
            resp.get("ParameterNames"),
            resp["Error"].get("Message") or "",
        )
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _request_id_between(message, head):
    """The text between a refusal message's fixed head and its fixed tail."""
    return message[len(head):-len(_TAIL)]


def _summaries(label, call):
    """Run a well-formed listing and return its Summaries list."""
    out = call()
    assert out["ResponseMetadata"]["HTTPStatusCode"] == 200, f"{label}: expected HTTP 200, got {out!r}"
    assert isinstance(out.get("Summaries"), list), f"{label}: expected a Summaries list, got {out!r}"
    return out["Summaries"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListOpsItemRelatedItems refuses a missing OpsItemId, an OpsItemId paired with an AssociationId filter
    and an unissued NextToken with OpsItemInvalidParameterException naming the parameter, while each
    legal neighbour on the same OpsItem id lists an empty related-item set."""
    ssm = ctx.client("ssm")
    # An id in the OpsItem pattern that no OpsItem carries, distinct on every run.
    ops_item_id = "oi-" + hashlib.sha256(ctx.unique_name("sim2real-behav-oi-").encode()).hexdigest()[:12]

    plain = _summaries("OpsItemId alone", lambda: ssm.list_ops_item_related_items(OpsItemId=ops_item_id))
    assert plain == [], f"an OpsItem id nothing was related to listed {plain!r}"

    status, code, names, message = _refused(lambda: ssm.list_ops_item_related_items(MaxResults=10))
    assert (status, code, names) == (400, _CODE, ["OpsItemId"]), (
        f"no OpsItemId: expected (400, {_CODE!r}, ['OpsItemId']), got {(status, code, names)!r}"
    )
    assert message.startswith(_MISSING_ID) and message.endswith(_TAIL), (
        f"no OpsItemId: expected {_MISSING_ID!r}<request id>{_TAIL!r}, got {message!r}"
    )
    assert _REQUEST_ID.fullmatch(_request_id_between(message, _MISSING_ID)), (
        f"no OpsItemId: the message's request id is not a lowercase UUID: {message!r}"
    )

    by_type = _summaries(
        "OpsItemId with a ResourceType filter",
        lambda: ssm.list_ops_item_related_items(
            OpsItemId=ops_item_id,
            Filters=[{"Key": "ResourceType", "Values": ["AWS::SSM::Document"], "Operator": "Equal"}],
        ),
    )
    assert by_type == [], f"a ResourceType filter on an unrelated OpsItem id listed {by_type!r}"

    status, code, names, message = _refused(
        lambda: ssm.list_ops_item_related_items(
            OpsItemId=ops_item_id,
            Filters=[{"Key": "AssociationId", "Values": [ops_item_id], "Operator": "Equal"}],
        )
    )
    assert (status, code, names) == (400, _CODE, ["OpsItemId"]), (
        f"AssociationId filter: expected (400, {_CODE!r}, ['OpsItemId']), got {(status, code, names)!r}"
    )
    assert message.startswith(_ID_WITH_ASSOCIATION) and message.endswith(_TAIL), (
        f"AssociationId filter: expected {_ID_WITH_ASSOCIATION!r}<request id>{_TAIL!r}, got {message!r}"
    )
    assert _REQUEST_ID.fullmatch(_request_id_between(message, _ID_WITH_ASSOCIATION)), (
        f"AssociationId filter: the message's request id is not a lowercase UUID: {message!r}"
    )

    status, code, names, message = _refused(
        lambda: ssm.list_ops_item_related_items(OpsItemId=ops_item_id, NextToken="not-a-continuation-token")
    )
    assert (status, code, names) == (400, _CODE, ["NextToken"]), (
        f"unissued NextToken: expected (400, {_CODE!r}, ['NextToken']), got {(status, code, names)!r}"
    )
    assert message.startswith(_BAD_TOKEN) and message.endswith(_TAIL), (
        f"unissued NextToken: expected {_BAD_TOKEN!r}<request id>{_TAIL!r}, got {message!r}"
    )
    assert _REQUEST_ID.fullmatch(_request_id_between(message, _BAD_TOKEN)), (
        f"unissued NextToken: the message's request id is not a lowercase UUID: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
