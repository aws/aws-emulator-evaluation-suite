"""network-migration-code-generation-before-mapping-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-migration-code-generation-before-mapping-rejected"
GROUP = "state"
SERVICES = ["mgn"]

# Bounds the asynchronous mapping and code generation jobs this check waits on.
_JOB_WAIT_S = 900

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_FINISHED = ("SUCCEEDED", "FAILED")
_STAGE_NOT_DONE = "The previous stage did not complete successfully; unable to start a new job."


def _cap(ctx, want_s: float) -> float:
    """At most ``want_s``, and never past the runner's remaining time minus a teardown margin."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(30.0, min(want_s, left - 120.0))


def _wait_for(read, satisfied, budget_s: float):
    """Poll ``read`` every 2 s until ``satisfied`` holds or the budget ends; return the last read."""
    end = time.monotonic() + budget_s
    seen = read()
    while not satisfied(seen) and time.monotonic() < end:
        time.sleep(2)
        seen = read()
    return seen


def _listed(call, **request):
    """Items of every page of a nextToken-paged listing."""
    out, token = [], None
    for _ in range(50):
        page = call(**request, **({"nextToken": token} if token else {}))
        out.extend(page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return out
    raise AssertionError(f"{call.__name__} answered a nextToken on 50 consecutive pages")


def _job_status(call, scope, job_id):
    """The status of job ``job_id`` in its filtered listing, or None while it is not listed."""
    jobs = _listed(call, **scope, filters={"jobIDs": [job_id]})
    assert len(jobs) <= 1, f"one job id selected {len(jobs)} jobs: {jobs!r}"
    return jobs[0].get("status") if jobs else None


def _error(call):
    """(code, message) of the refusal ``call`` meets; it raises if the call succeeds instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_bucket(s3, bucket):
    """Empty and delete the bucket; NoSuchBucket means it is already gone."""
    try:
        objects = []
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objects.extend({"Key": o["Key"]} for o in page.get("Contents", []))
        for at in range(0, len(objects), 1000):
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objects[at:at + 1000], "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_definition(mgn, nmd_id):
    """Delete the definition (already deleted is fine), then wait until it reads as not found."""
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
    raise AssertionError("the definition was still readable 60 s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """StartNetworkMigrationCodeGeneration on an execution whose mapping has not succeeded is refused
    with ConflictException and starts no job; once mapping succeeds the identical call starts one.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-nmcgr-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    nmd_id = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-nmcgr-"),
        definitionType="NEW_NETWORK",
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={"topology": "ISOLATED_VPC"},
        tags={"sim2real": CHECK},
    )["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda nid=nmd_id: _drop_definition(mgn, nid))

    runs = _wait_for(
        lambda: _listed(mgn.list_network_migration_executions, networkMigrationDefinitionID=nmd_id),
        bool,
        _cap(ctx, 60),
    )
    assert len(runs) == 1, f"the new definition listed {len(runs)} executions: {runs!r}"
    exec_id = runs[0]["networkMigrationExecutionID"]
    assert _UUID.fullmatch(exec_id), f"execution id is not a lowercase UUID (length {len(exec_id)})"
    scope = {"networkMigrationDefinitionID": nmd_id, "networkMigrationExecutionID": exec_id}

    def generate():
        return mgn.start_network_migration_code_generation(**scope, codeGenerationOutputFormatTypes=["CDK_L1"])

    refused = _error(generate)
    assert refused == ("ConflictException", _STAGE_NOT_DONE), (
        f"code generation before any mapping answered {refused!r}, expected ConflictException"
    )

    # The refusal started nothing and left the execution where it was.
    jobs = _listed(mgn.list_network_migration_code_generations, **scope)
    assert jobs == [], f"the refused request left code generation jobs {jobs!r}"
    state = [
        (e.get("status"), e.get("stage"), e.get("activity"))
        for e in _listed(mgn.list_network_migration_executions, networkMigrationDefinitionID=nmd_id)
    ]
    assert state == [("PENDING", "MAPPING", "MAPPING")], f"after the refusal the execution read {state!r}"

    mapping_id = mgn.start_network_migration_mapping(**scope, securityGroupMappingStrategy="SKIP")["jobID"]
    mapping = _wait_for(
        lambda: _job_status(mgn.list_network_migration_mappings, scope, mapping_id),
        lambda s: s in _FINISHED,
        _cap(ctx, _JOB_WAIT_S),
    )
    assert mapping == "SUCCEEDED", f"mapping the NEW_NETWORK definition ended as {mapping!r}"

    job_id = generate().get("jobID", "")
    assert _UUID.fullmatch(job_id), f"after mapping, code generation answered job id of length {len(job_id)}"
    # The job runs to its end before teardown deletes the definition it belongs to.
    final = _wait_for(
        lambda: _job_status(mgn.list_network_migration_code_generations, scope, job_id),
        lambda s: s in _FINISHED,
        _cap(ctx, _JOB_WAIT_S),
    )
    assert final == "SUCCEEDED", f"the code generation the refusal had blocked ended as {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
