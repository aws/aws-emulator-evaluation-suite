"""lake-formation-tag-association-update-rejected-while-database-patch-applies."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lake-formation-tag-association-update-rejected-while-database-patch-applies"
GROUP = "provisioning-type"
SERVICES = ["cloudcontrol", "cloudformation", "glue"]

ASSOCIATION_TYPE = "AWS::LakeFormation::TagAssociation"
DATABASE_TYPE = "AWS::Glue::Database"
_REQUEST_WAIT_S = 180.0
_TERMINAL = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
_PAGE_LIMIT = 40


def _refused(fn):
    """Return (code, message) of the refusal ``fn`` raises; raise if AWS accepts it."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {accepted!r}")


def _settle(cc, token):
    stop = time.monotonic() + _REQUEST_WAIT_S
    while True:
        progress = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if progress["OperationStatus"] in _TERMINAL:
            return progress
        if time.monotonic() > stop:
            raise AssertionError(f"no terminal status within {_REQUEST_WAIT_S}s: {progress!r}")
        time.sleep(2.0)


def _update_requests_for(cc, type_name, identifier):
    """Every UPDATE request Cloud Control lists for this type and identifier."""
    found = []
    kwargs = {"ResourceRequestStatusFilter": {"Operations": ["UPDATE"]}, "MaxResults": 100}
    for _ in range(_PAGE_LIMIT):
        page = cc.list_resource_requests(**kwargs)
        found.extend(
            r for r in page.get("ResourceRequestStatusSummaries", [])
            if r.get("TypeName") == type_name and r.get("Identifier") == identifier
        )
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListResourceRequests still paging after {_PAGE_LIMIT} pages")


def _drop_database(glue, name):
    try:
        glue.delete_database(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResource on the IMMUTABLE AWS::LakeFormation::TagAssociation type is refused with
    UnsupportedActionException and records no request, while the same call shape on the
    FULLY_MUTABLE Glue database it would tag applies its patch in Glue.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-types.html
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    glue = ctx.client("glue")

    association = cfn.describe_type(Type="RESOURCE", TypeName=ASSOCIATION_TYPE)
    assert association["ProvisioningType"] == "IMMUTABLE", (
        f"{ASSOCIATION_TYPE} is registered as {association['ProvisioningType']!r}, "
        f"expected IMMUTABLE"
    )
    handlers = sorted(json.loads(association["Schema"])["handlers"])
    assert handlers == ["create", "delete", "list", "read"], (
        f"{ASSOCIATION_TYPE} declares handlers {handlers!r}; an IMMUTABLE type has no update"
    )
    database_type = cfn.describe_type(Type="RESOURCE", TypeName=DATABASE_TYPE)
    assert database_type["ProvisioningType"] == "FULLY_MUTABLE", (
        f"{DATABASE_TYPE} is registered as {database_type['ProvisioningType']!r}, "
        f"expected FULLY_MUTABLE"
    )

    db_name = ctx.unique_name("sim2real-xsvc-cclf-").replace("-", "_").lower()
    glue.create_database(
        DatabaseInput={"Name": db_name, "Description": "before"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_database(glue, db_name))

    patch = json.dumps(
        [{"op": "replace", "path": "/DatabaseInput/Description", "value": "after"}]
    )
    association_id = f"{ctx.account}:{db_name}|{ctx.account}:{db_name}"
    code, message = _refused(
        lambda: cc.update_resource(
            TypeName=ASSOCIATION_TYPE, Identifier=association_id, PatchDocument=patch
        )
    )
    assert (code, message) == (
        "UnsupportedActionException",
        f"Resource type {ASSOCIATION_TYPE} does not support UPDATE action",
    ), f"UpdateResource on {ASSOCIATION_TYPE} answered {code!r}: {message!r}"
    stray = _update_requests_for(cc, ASSOCIATION_TYPE, association_id)
    assert stray == [], f"the refused update still left resource requests: {stray!r}"

    token = cc.update_resource(
        TypeName=DATABASE_TYPE, Identifier=db_name, PatchDocument=patch
    )["ProgressEvent"]["RequestToken"]
    applied = _settle(cc, token)
    assert applied["OperationStatus"] == "SUCCESS", (
        f"the patch on {DATABASE_TYPE} ended {applied!r}"
    )
    description = glue.get_database(Name=db_name)["Database"].get("Description")
    assert description == "after", (
        f"Glue reports Description {description!r} after the accepted patch, expected 'after'"
    )
    recorded = [r["RequestToken"] for r in _update_requests_for(cc, DATABASE_TYPE, db_name)]
    assert recorded == [token], (
        f"ListResourceRequests holds {len(recorded)} UPDATE request(s) for the patched "
        f"database, expected exactly the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
