"""network-migration-code-generation-succeeds-after-mapping."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-migration-code-generation-succeeds-after-mapping"
GROUP = "lifecycle"
SERVICES = ["mgn"]

# Mapping and code generation run as asynchronous jobs; each wait is bounded by this and by
# what the runner still grants the check.
_JOB_WAIT_S = 900

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_NMD_ID = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_DONE = ("SUCCEEDED", "FAILED")


def _bound(ctx, cap_s: float) -> float:
    """``cap_s``, cut to the runner's remaining time less a margin kept for teardown."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 120.0))


def _until(read, ready, budget_s: float):
    """Re-read until ``ready`` accepts the answer or ``budget_s`` runs out; the last answer."""
    deadline = time.monotonic() + budget_s
    answer = read()
    while not ready(answer) and time.monotonic() < deadline:
        time.sleep(2)
        answer = read()
    return answer


def _items(call, **request):
    """All items across the nextToken pages of one network migration listing."""
    found, token = [], None
    for _ in range(50):
        page = call(**request, **({"nextToken": token} if token else {}))
        found.extend(page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError(f"{call.__name__} kept answering a nextToken for 50 pages")


def _one_job(call, scope, job_id):
    """The job with ``job_id`` from a listing filtered on it, or None while it is unlisted."""
    jobs = _items(call, **scope, filters={"jobIDs": [job_id]})
    assert len(jobs) <= 1, f"a listing filtered on one job id answered {len(jobs)} jobs: {jobs!r}"
    return jobs[0] if jobs else None


def _remove_bucket(s3, bucket):
    """Delete whatever the jobs wrote and then the bucket; a missing bucket is already gone."""
    try:
        keys = []
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys.extend({"Key": o["Key"]} for o in page.get("Contents", []))
        for at in range(0, len(keys), 1000):
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys[at:at + 1000], "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_definition(mgn, nmd_id):
    """Delete the definition, unless already gone, and wait for a read to answer not found."""
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(30):
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the definition still read back 60 s after DeleteNetworkMigrationDefinition")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """Once mapping succeeds, StartNetworkMigrationCodeGeneration returns a job id that is listed as
    SUCCEEDED per format and moves the execution to CODE_GENERATION; segment, deployment and
    deployed-stack listings answer for that execution, and stop answering once it is deleted.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-nmcg-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    nmd_id = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-nmcg-"),
        definitionType="NEW_NETWORK",
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={"topology": "ISOLATED_VPC"},
        tags={"sim2real": CHECK},
    )["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda nid=nmd_id: _remove_definition(mgn, nid))
    assert _NMD_ID.fullmatch(nmd_id), f"definition id is not nmd- and 17 alphanumerics (length {len(nmd_id)})"

    staged = _until(
        lambda: _items(mgn.list_network_migration_executions, networkMigrationDefinitionID=nmd_id),
        bool,
        _bound(ctx, 60),
    )
    assert len(staged) == 1, f"the new definition listed {len(staged)} executions: {staged!r}"
    exec_id = staged[0]["networkMigrationExecutionID"]
    assert _UUID.fullmatch(exec_id), f"execution id is not a lowercase UUID (length {len(exec_id)})"
    scope = {"networkMigrationDefinitionID": nmd_id, "networkMigrationExecutionID": exec_id}

    mapping_id = mgn.start_network_migration_mapping(**scope, securityGroupMappingStrategy="SKIP")["jobID"]
    assert _UUID.fullmatch(mapping_id), f"mapping job id is not a lowercase UUID (length {len(mapping_id)})"
    mapped = _until(
        lambda: _one_job(mgn.list_network_migration_mappings, scope, mapping_id),
        lambda j: j is not None and j.get("status") in _DONE,
        _bound(ctx, _JOB_WAIT_S),
    )
    assert mapped is not None and mapped.get("status") == "SUCCEEDED", (
        f"mapping a NEW_NETWORK definition ended as {mapped!r}, expected SUCCEEDED"
    )
    mapper_segments = _items(mgn.list_network_migration_mapper_segments, **scope)
    assert mapper_segments == [], f"a design with no segments mapped to {mapper_segments!r}"

    started = mgn.start_network_migration_code_generation(**scope, codeGenerationOutputFormatTypes=["CDK_L1"])
    job_id = started.get("jobID", "")
    assert _UUID.fullmatch(job_id), f"code generation job id is not a lowercase UUID: {started!r}"
    assert job_id != mapping_id, "code generation answered the mapping job's id"

    job = _until(
        lambda: _one_job(mgn.list_network_migration_code_generations, scope, job_id),
        lambda j: j is not None and j.get("status") in _DONE,
        _bound(ctx, _JOB_WAIT_S),
    )
    assert job is not None, "the started code generation job never appeared under its execution"
    owners = (job.get("networkMigrationExecutionID") == exec_id, job.get("networkMigrationDefinitionID") == nmd_id)
    assert owners == (True, True), f"the listed job names another execution or definition: {job!r}"
    assert job.get("status") == "SUCCEEDED", f"code generation ended as {job.get('status')!r}: {job!r}"
    per_format = {k: v.get("status") for k, v in (job.get("codeGenerationOutputFormatStatusDetailsMap") or {}).items()}
    assert per_format == {"CDK_L1": "SUCCEEDED"}, f"per-format statuses were {per_format!r}, expected CDK_L1 SUCCEEDED"

    execution = _items(
        mgn.list_network_migration_executions,
        networkMigrationDefinitionID=nmd_id,
        filters={"networkMigrationExecutionIDs": [exec_id]},
    )
    progress = [(e.get("status"), e.get("stage"), e.get("activity")) for e in execution]
    assert progress == [("SUCCEEDED", "CODE_GENERATION", "CODE_GENERATION")], (
        f"after code generation the execution read {progress!r}, expected SUCCEEDED at CODE_GENERATION"
    )

    # Code generation segments derive from mapper segments, so an empty mapping generates none.
    segments = _items(mgn.list_network_migration_code_generation_segments, **scope)
    assert segments == [], f"code generation over no mapper segments listed segments {segments!r}"
    deployments = _items(mgn.list_network_migration_deployments, **scope)
    assert deployments == [], f"with no deployment started the execution listed deployment jobs {deployments!r}"
    by_job = _items(mgn.list_network_migration_deployments, **scope, filters={"jobIDs": [job_id]})
    assert by_job == [], f"the code generation job id selected deployment jobs {by_job!r}"
    stacks = _items(mgn.list_network_migration_deployed_stacks, **scope)
    assert stacks == [], f"with no deployment started the execution listed deployed stacks {stacks!r}"

    _remove_definition(mgn, nmd_id)
    gone = f"NetworkMigrationDefinition with Id: '{nmd_id}' was not found"
    for name, call in (
        ("code generation segments", mgn.list_network_migration_code_generation_segments),
        ("deployments", mgn.list_network_migration_deployments),
        ("deployed stacks", mgn.list_network_migration_deployed_stacks),
    ):
        got = _refusal(lambda c=call: c(**scope))
        assert got == ("ResourceNotFoundException", gone), (
            f"listing {name} of a deleted definition answered {(got[0], (got[1] or '').replace(nmd_id, '<id>'))!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
