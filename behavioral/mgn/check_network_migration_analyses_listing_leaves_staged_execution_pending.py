"""network-migration-analyses-listing-leaves-staged-execution-pending."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-migration-analyses-listing-leaves-staged-execution-pending"
GROUP = "read-after-write"
SERVICES = ["mgn"]

_TOPOLOGY_KEY = "model/estate.json"
_NMD = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_LOWER_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _wait_s(ctx, floor: float, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(floor, min(ceiling, left - 45))


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_object(Bucket=bucket, Key=_TOPOLOGY_KEY)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_definition(mgn, nmd_id: str, budget_s: float) -> None:
    """Delete the definition and read until it is reported not found."""
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"definition still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _all_analyses(mgn, nmd_id: str, exec_id: str) -> list:
    """Every analysis job across pages, following nextToken until it is absent."""
    jobs, token = [], None
    for _ in range(25):
        kwargs = {"networkMigrationDefinitionID": nmd_id, "networkMigrationExecutionID": exec_id}
        if token:
            kwargs["nextToken"] = token
        page = mgn.list_network_migration_analyses(**kwargs)
        jobs.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return jobs
    raise AssertionError("ListNetworkMigrationAnalyses still paging after 25 pages")


def _staged(mgn, nmd_id: str, budget_s: float) -> dict:
    """The one execution a new definition stages, read until it is listed."""
    stop = time.monotonic() + budget_s
    while True:
        items = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"]
        if items or time.monotonic() > stop:
            break
        time.sleep(2)
    assert len(items) == 1, f"a new definition listed {len(items)} executions: {items!r}"
    return items[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """A staged execution's analysis jobs list empty, and reading them starts nothing: the
    execution stays PENDING at the MAPPING stage.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-mgn-ana-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_TOPOLOGY_KEY, Body=b"{}", ContentType="application/json")

    made = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-behav-mgn-ana-"),
        sourceConfigurations=[{
            "sourceEnvironment": "LOGICAL_MODEL",
            "sourceS3Configuration": {
                "s3Bucket": bucket, "s3BucketOwner": ctx.account, "s3Key": _TOPOLOGY_KEY,
            },
        }],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": "10.93.0.0/24",
            "outboundCidr": "10.93.1.0/24",
            "inspectionCidr": "10.93.2.0/24",
        },
        tags={"sim2real": CHECK},
    )
    nmd_id = made["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda n=nmd_id: _drop_definition(mgn, n, _wait_s(ctx, 20, 90)))
    assert _NMD.fullmatch(nmd_id), f"definition id is not nmd- plus 17 alphanumerics (length {len(nmd_id)})"

    before = _staged(mgn, nmd_id, _wait_s(ctx, 20, 90))
    exec_id = before["networkMigrationExecutionID"]
    assert _LOWER_UUID.fullmatch(exec_id), f"execution id is not a lowercase UUID (length {len(exec_id)})"

    jobs = _all_analyses(mgn, nmd_id, exec_id)
    assert jobs == [], f"an execution with no analysis started listed jobs: {jobs!r}"

    after = _staged(mgn, nmd_id, _wait_s(ctx, 20, 90))
    assert after["networkMigrationExecutionID"] == exec_id, "the definition's execution changed id"
    state = (after.get("status"), after.get("stage"), after.get("activity"))
    assert state == ("PENDING", "MAPPING", "MAPPING"), (
        f"after listing analyses the execution read (status, stage, activity) {state!r}, "
        "expected ('PENDING', 'MAPPING', 'MAPPING')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
