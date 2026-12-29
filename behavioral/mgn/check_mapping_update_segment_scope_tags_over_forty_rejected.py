"""mapping-update-segment-scope-tags-over-forty-rejected."""
from __future__ import annotations

import io
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mapping-update-segment-scope-tags-over-forty-rejected"
GROUP = "network-migration"
SERVICES = ["mgn"]

_TERMINAL = ("SUCCEEDED", "FAILED")
_DEFINITION_ID = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_INVENTORY = {
    "RVTools_tabvNetwork.csv": [
        ["VM", "Powerstate", "Template", "NIC label", "Adapter", "Network", "Switch",
         "Connected", "Starts Connected", "Mac Address", "Type", "IPv4 Address",
         "IPv6 Address", "Datacenter", "Cluster", "Host", "VM ID", "VM UUID"],
        ["billing-1", "poweredOn", "False", "Network adapter 1", "VMXNET3", "pg-billing",
         "dvs-west", "True", "True", "00:50:56:2d:00:31", "Assigned", "10.81.16.31", "",
         "dc-west", "cl-west", "esx-w1", "vm-931", "4244dddd-3333-4333-8333-000000000931"],
    ],
    "RVTools_tabvPort.csv": [
        ["Host", "Datacenter", "Cluster", "Port Group", "Switch", "VLAN"],
        ["esx-w1", "dc-west", "cl-west", "pg-billing", "dvs-west", "521"],
    ],
    "RVTools_tabvInfo.csv": [
        ["VM", "Powerstate", "Template", "Primary IP Address", "Network #1", "CPUs", "Memory",
         "OS according to the configuration file", "Datacenter", "Cluster", "Host"],
        ["billing-1", "poweredOn", "False", "10.81.16.31", "pg-billing", "1", "2048", "Linux",
         "dc-west", "cl-west", "esx-w1"],
    ],
}


def _inventory_zip() -> bytes:
    """An RVTools export of one VM on one port group, as the VSPHERE source reads it."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, rows in _INVENTORY.items():
            text = "\n".join(",".join(f'"{cell}"' for cell in row) for row in rows) + "\n"
            archive.writestr(name, text)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> ClientError:
    """The ClientError ``fn`` raises; an accepted call raises AssertionError naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _poll(ctx, read, done, what: str, wanted: float = 300.0):
    """``read()`` until ``done(value)`` holds; raises naming the last value when time runs out."""
    deadline = time.monotonic() + _cap(ctx, wanted)
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_definition(ctx, mgn, definition_id: str) -> None:
    mgn.delete_network_migration_definition(networkMigrationDefinitionID=definition_id)

    def gone() -> bool:
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=definition_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, "definition deletion", 120.0)


def _paged(call, **kwargs) -> list:
    items = []
    token = None
    while True:
        page = call(**kwargs, **({"nextToken": token} if token else {}))
        items += page.get("items", [])
        token = page.get("nextToken")
        if not token:
            return items


def _shaped(value, pattern: re.Pattern, what: str) -> str:
    """``value`` when it is a string matching ``pattern`` in full; raises naming its shape."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"{what} is not of the documented form: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else None}"
    )
    return value


def _scope_tags(count: int) -> dict:
    return {f"zone{k:02d}": f"tier{k:02d}" for k in range(1, count + 1)}


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "requires:mgn-initialized",
)
def run(ctx) -> None:
    """On a mapped execution, a mapping update giving the mapped segment 41 scope tags is refused
    and starts no job; 40 on the same segment runs to SUCCEEDED and persists.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-nmd-scope-")
    bucket = name.lower()

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    s3.put_object(Bucket=bucket, Key="estate/rvtools.zip", Body=_inventory_zip())

    definition = mgn.create_network_migration_definition(
        name=name,
        sourceConfigurations=[
            {
                "sourceEnvironment": "VSPHERE",
                "sourceS3Configuration": {
                    "s3Bucket": bucket,
                    "s3BucketOwner": ctx.account,
                    "s3Key": "estate/rvtools.zip",
                },
            }
        ],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={"topology": "ISOLATED_VPC", "inboundCidr": "10.140.0.0/24"},
        tags={"sim2real": name},
    )
    definition_id = _shaped(
        definition.get("networkMigrationDefinitionID"), _DEFINITION_ID, "the definition id"
    )
    ctx.on_cleanup(
        _teardown(lambda: _delete_definition(ctx, mgn, definition_id), "ResourceNotFoundException")
    )

    executions = _poll(
        ctx,
        lambda: _paged(
            mgn.list_network_migration_executions, networkMigrationDefinitionID=definition_id
        ),
        lambda found: len(found) == 1,
        "the staged execution",
        60.0,
    )
    execution_id = _shaped(
        executions[0].get("networkMigrationExecutionID"), _UUID, "the execution id"
    )
    ids = {"networkMigrationDefinitionID": definition_id, "networkMigrationExecutionID": execution_id}

    mapping_job = _shaped(
        mgn.start_network_migration_mapping(securityGroupMappingStrategy="SKIP", **ids).get("jobID"),
        _UUID,
        "the mapping job id",
    )
    mappings = _poll(
        ctx,
        lambda: [
            m for m in _paged(mgn.list_network_migration_mappings, **ids) if m.get("jobID") == mapping_job
        ],
        lambda found: bool(found) and found[0].get("status") in _TERMINAL,
        "the mapping job",
    )
    assert mappings[0]["status"] == "SUCCEEDED", f"the mapping job ended {mappings[0]!r}"

    mapped = _poll(
        ctx,
        lambda: _paged(mgn.list_network_migration_mapper_segments, **ids),
        bool,
        "the mapped segments",
        60.0,
    )
    assert len(mapped) == 1, f"the one-port-group inventory mapped to segments {mapped!r}"
    segment_id = _shaped(mapped[0].get("segmentID"), _UUID, "the mapped segment id")

    def update(count: int):
        return mgn.start_network_migration_mapping_update(
            segments=[
                {"segmentID": segment_id, "operation": {"update": {"scopeTags": _scope_tags(count)}}}
            ],
            **ids,
        )

    exc = _refused(lambda: update(41))
    err = exc.response["Error"]
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert (status, err["Code"], err.get("Message")) == (
        400,
        "BadRequestException",
        "Invalid request body",
    ), f"a segment update with 41 scope tags gave {status!r} {err!r}"
    started = _paged(mgn.list_network_migration_mapping_updates, **ids)
    assert started == [], f"a refused update started a job: {started!r}"

    job_id = _shaped(update(40).get("jobID"), _UUID, "the mapping update job id")
    jobs = _poll(
        ctx,
        lambda: _paged(
            mgn.list_network_migration_mapping_updates, filters={"jobIDs": [job_id]}, **ids
        ),
        lambda found: bool(found) and found[0].get("status") in _TERMINAL,
        "the mapping update job",
    )
    assert [(j.get("jobID"), j.get("status")) for j in jobs] == [(job_id, "SUCCEEDED")], (
        f"the 40-tag mapping update ended {jobs!r}"
    )

    segments = _poll(
        ctx,
        lambda: [
            s for s in _paged(mgn.list_network_migration_mapper_segments, **ids)
            if s.get("segmentID") == segment_id
        ],
        lambda found: len(found) == 1 and found[0].get("scopeTags") == _scope_tags(40),
        "the updated segment's scope tags",
        60.0,
    )
    assert segments[0].get("name") == mapped[0].get("name"), (
        f"the scope-tag update renamed the segment to {segments[0].get('name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
