"""list-network-migration-executions-single-page-no-token-max-results-bound."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-network-migration-executions-single-page-no-token-max-results-bound"
GROUP = "pagination"
SERVICES = ["mgn"]

_DEFINITION_ID = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_OBJECT = "seed/network.json"


def _workspace_bucket(ctx):
    """Own bucket for the definition's source model and artifacts."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mgn-pg-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _cleanup():
        try:
            s3.delete_object(Bucket=bucket, Key=_OBJECT)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_cleanup)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=b"{}")
    return bucket


def _retire(mgn, nmd_id):
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit = time.monotonic() + 40
    while time.monotonic() < limit:
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("definition not reported gone within 40 s of its delete")


def _rejection(call):
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListNetworkMigrationExecutions answers a definition's one execution on a single page with no
    nextToken at maxResults 1 and 1000; the paginator yields it once and maxResults 1001 is refused.
    """
    mgn = ctx.client("mgn")
    bucket = _workspace_bucket(ctx)
    made = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-mgn-pg-"),
        sourceConfigurations=[
            {
                "sourceEnvironment": "LOGICAL_MODEL",
                "sourceS3Configuration": {
                    "s3Bucket": bucket, "s3BucketOwner": ctx.account, "s3Key": _OBJECT,
                },
            }
        ],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": "10.87.0.0/24",
            "outboundCidr": "10.87.1.0/24",
            "inspectionCidr": "10.87.2.0/24",
        },
        tags={"sim2real": CHECK},
    )
    nmd_id = made["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda nid=nmd_id: _retire(mgn, nid))
    assert _DEFINITION_ID.fullmatch(nmd_id), (
        f"the definition id is not nmd- plus 17 alphanumerics (length {len(nmd_id)})"
    )

    limit = time.monotonic() + 60
    unpaged = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"]
    while not unpaged and time.monotonic() < limit:
        time.sleep(2)
        unpaged = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"]
    expected = [e["networkMigrationExecutionID"] for e in unpaged]
    assert len(expected) == 1, f"a new definition listed {len(expected)} executions, expected 1"
    assert all(_EXECUTION_ID.fullmatch(i) for i in expected), (
        f"an execution id is not a lowercase UUID (lengths {[len(i) for i in expected]})"
    )

    for size in (1, 1000):
        page = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id, maxResults=size)
        listed = [e["networkMigrationExecutionID"] for e in page["items"]]
        assert listed == expected, (
            f"maxResults={size} listed {len(listed)} id(s), expected the one execution: "
            f"match={listed == expected}"
        )
        assert not page.get("nextToken"), (
            f"maxResults={size} over a single execution returned a nextToken, expected the page to be terminal"
        )

    paginated = [
        e["networkMigrationExecutionID"]
        for page in mgn.get_paginator("list_network_migration_executions").paginate(
            networkMigrationDefinitionID=nmd_id, PaginationConfig={"PageSize": 1}
        )
        for e in page["items"]
    ]
    assert paginated == expected, f"the paginator yielded {len(paginated)} id(s), expected the one execution"

    over = _rejection(
        lambda: mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id, maxResults=1001)
    )
    assert over == ("BadRequestException", "Invalid request body"), (
        f"maxResults=1001 was answered {over!r}, expected ('BadRequestException', 'Invalid request body')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
