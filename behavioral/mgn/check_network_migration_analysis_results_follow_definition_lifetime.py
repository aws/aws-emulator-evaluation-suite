"""network-migration-analysis-results-follow-definition-lifetime."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-migration-analysis-results-follow-definition-lifetime"
GROUP = "read-after-write"
SERVICES = ["mgn"]

_SOURCE = "inputs/landscape.json"
_EXECUTION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DEFINITION = re.compile(r"nmd-[0-9a-zA-Z]{17}")


def _seconds(ctx, low: float, high: float) -> float:
    left = ctx.time_left()
    return high if left is None else max(low, min(high, left - 45))


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is reported as a failure."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, it answered {got!r}")


def _remove_store(s3, bucket: str) -> None:
    try:
        s3.delete_object(Bucket=bucket, Key=_SOURCE)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_definition(mgn, nmd_id: str, budget_s: float) -> None:
    """Delete (gone already is fine), then read until the definition is not found."""
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + budget_s
    while True:
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"the definition was still readable {budget_s:.0f}s after delete")
        time.sleep(2)


def _results(mgn, nmd_id: str, exec_id: str) -> list:
    found, token = [], None
    for _ in range(25):
        req = {"networkMigrationDefinitionID": nmd_id, "networkMigrationExecutionID": exec_id}
        if token:
            req["nextToken"] = token
        page = mgn.list_network_migration_analysis_results(**req)
        found.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListNetworkMigrationAnalysisResults kept issuing nextToken for 25 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """Analysis results of a definition's staged execution list empty while the definition
    exists; once it is deleted the same listing is not found.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")

    store = ctx.unique_name("sim2real-behav-mgn-res-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=store, **where)
    ctx.on_cleanup(lambda b=store: _remove_store(s3, b))
    s3.put_bucket_tagging(Bucket=store, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=store, Key=_SOURCE, Body=b"{}", ContentType="application/json")

    created = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-behav-mgn-res-"),
        description="analysis results lifetime",
        sourceConfigurations=[{
            "sourceEnvironment": "LOGICAL_MODEL",
            "sourceS3Configuration": {"s3Bucket": store, "s3BucketOwner": ctx.account, "s3Key": _SOURCE},
        }],
        targetS3Configuration={"s3Bucket": store, "s3BucketOwner": ctx.account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": "10.94.0.0/24",
            "outboundCidr": "10.94.1.0/24",
            "inspectionCidr": "10.94.2.0/24",
        },
        tags={"sim2real": CHECK},
    )
    nmd_id = created["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda n=nmd_id: _remove_definition(mgn, n, _seconds(ctx, 20, 90)))
    assert _DEFINITION.fullmatch(nmd_id), f"unexpected definition id form (length {len(nmd_id)})"

    end = time.monotonic() + _seconds(ctx, 20, 90)
    staged = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"]
    while not staged and time.monotonic() < end:
        time.sleep(2)
        staged = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"]
    assert len(staged) == 1, f"expected one staged execution, the definition listed {staged!r}"
    exec_id = staged[0]["networkMigrationExecutionID"]
    assert _EXECUTION.fullmatch(exec_id), f"execution id is not a lowercase UUID (length {len(exec_id)})"

    plain = _results(mgn, nmd_id, exec_id)
    assert plain == [], f"an execution that ran no analysis listed results: {plain!r}"

    _remove_definition(mgn, nmd_id, _seconds(ctx, 20, 90))
    code, message = _refusal(lambda: mgn.list_network_migration_analysis_results(
        networkMigrationDefinitionID=nmd_id, networkMigrationExecutionID=exec_id,
    ))
    assert code == "ResourceNotFoundException", (
        f"results of a deleted definition answered {code!r}, expected ResourceNotFoundException"
    )
    # The message template is graded around the id it names, whose form alone is checked.
    message = message or ""
    template = _DEFINITION.sub("<id>", message)
    assert message.startswith("NetworkMigrationDefinition with Id: '"), f"not-found message {template!r}"
    assert message.endswith("' was not found"), f"not-found message {template!r}"
    named = message[len("NetworkMigrationDefinition with Id: '"):-len("' was not found")]
    assert _DEFINITION.fullmatch(named), f"not-found message {template!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
