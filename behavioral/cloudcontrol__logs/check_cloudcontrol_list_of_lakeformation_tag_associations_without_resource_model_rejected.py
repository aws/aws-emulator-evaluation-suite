"""cloudcontrol-list-of-lakeformation-tag-associations-without-resource-model-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-list-of-lakeformation-tag-associations-without-resource-model-rejected"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "logs"]

_ASSOC = "AWS::LakeFormation::TagAssociation"
_GROUP_TYPE = "AWS::Logs::LogGroup"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(call) -> tuple:
    """``(code, message)`` of the refusal; a call AWS answers instead raises."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answered!r}")


def _listed_ids(cc, type_name: str) -> list:
    """Every Identifier ListResources returns for ``type_name``, following NextToken."""
    ids, kwargs = [], {"TypeName": type_name}
    while True:
        page = cc.list_resources(**kwargs)
        ids.extend(d["Identifier"] for d in page["ResourceDescriptions"])
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResources for AWS::LakeFormation::TagAssociation is served by a list handler that needs a
    ResourceModel naming its Resource, so a bare request is refused with InvalidRequestException,
    while the same bare request lists the account's own log group for AWS::Logs::LogGroup.
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")

    name = ctx.unique_name("sim2real-xsvc-lfta-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": name})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))

    # Positive control: ListResources serves a listable type and finds the native resource.
    ids = _listed_ids(cc, _GROUP_TYPE)
    assert name in ids, f"ListResources for {_GROUP_TYPE} misses {name!r} among {len(ids)} ids"

    refused = _error_of(lambda: cc.list_resources(TypeName=_ASSOC))
    expected = ("InvalidRequestException",
                f"Missing or invalid ResourceModel property in {_ASSOC} list handler request input."
                "Required property:  (#: required key [Resource] not found)")
    assert refused == expected, f"expected {expected!r}, ListResources answered {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
