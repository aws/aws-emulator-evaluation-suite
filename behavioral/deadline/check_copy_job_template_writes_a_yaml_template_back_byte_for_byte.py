"""copy-job-template-writes-a-yaml-template-back-byte-for-byte."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-job-template-writes-a-yaml-template-back-byte-for-byte"
GROUP = "templates"
SERVICES = ["deadline", "logs", "s3"]

_SETTLED = ("FAILED", "CANCELED", "SUCCEEDED", "SUSPENDED", "NOT_COMPATIBLE")

# Comments and key order a YAML parser would drop, so only the stored source can reproduce them.
_YAML = """# render pass kept as submitted
specificationVersion: 'jobtemplate-2023-09'
name: ShutterPass
parameterDefinitions:
- name: Exposure
  type: FLOAT
  default: 1.5
steps:
- name: Develop   # one task
  script:
    actions:
      onRun:
        command: /bin/true
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive(ctx, dl, farm_id: str, queue_id: str, job_id: str) -> None:
    """Archive a job once its task run status settles; AWS refuses to archive it before."""
    stop = time.monotonic() + max(10.0, ctx.time_left() - 30.0)
    while True:
        job = dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id)
        if job.get("taskRunStatus") in _SETTLED:
            break
        if time.monotonic() > stop:
            raise RuntimeError(f"cleanup: job {job_id} has not settled, so it cannot be archived; "
                               f"taskRunStatus {job.get('taskRunStatus')!r}")
        time.sleep(2)
    dl.update_job(farmId=farm_id, queueId=queue_id, jobId=job_id, lifecycleStatus="ARCHIVED")


def _delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_queue_log_group(logs, farm_id: str, queue_id: str) -> None:
    """Delete the log group Deadline Cloud makes for a queue; deleting the queue leaves it behind."""
    name = f"/aws/deadline/{farm_id}/{queue_id}"
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    left = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    assert not any(g["logGroupName"] == name for g in left), f"log group {name} is still present"


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyJobTemplate of a job submitted as YAML reports templateType YAML and writes the submitted
    template to the caller's bucket byte for byte, comments included; a JSON job reports JSON.
    """
    dl = ctx.client("deadline")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-behav-dl-tpl-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _delete_bucket(s3, bucket), "NoSuchBucket"))

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-behav-tpl-farm-"),
                             tags={"sim2real": "behavioral"})["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.match(r"^farm-[0-9a-f]{32}$", farm_id), f"farmId has the wrong shape: {farm_id!r}"
    queue_id = dl.create_queue(farmId=farm_id, displayName=ctx.unique_name("sim2real-behav-tpl-q-"),
                               tags={"sim2real": "behavioral"})["queueId"]
    ctx.on_cleanup(lambda: _drop_queue_log_group(logs, farm_id, queue_id))
    ctx.on_cleanup(_teardown(lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id),
                             "ResourceNotFoundException"))
    assert re.match(r"^queue-[0-9a-f]{32}$", queue_id), f"queueId has the wrong shape: {queue_id!r}"

    yaml_job = dl.create_job(farmId=farm_id, queueId=queue_id, template=_YAML,
                             templateType="YAML", priority=50)["jobId"]
    ctx.on_cleanup(_teardown(lambda: _archive(ctx, dl, farm_id, queue_id, yaml_job),
                             "ResourceNotFoundException"))
    assert re.match(r"^job-[0-9a-f]{32}$", yaml_job), f"jobId has the wrong shape: {yaml_job!r}"
    json_source = '{"specificationVersion": "jobtemplate-2023-09", "name": "Flat", ' \
                  '"steps": [{"name": "S", "script": {"actions": {"onRun": {"command": "/bin/true"}}}}]}'
    json_job = dl.create_job(farmId=farm_id, queueId=queue_id, template=json_source,
                             templateType="JSON", priority=50)["jobId"]
    ctx.on_cleanup(_teardown(lambda: _archive(ctx, dl, farm_id, queue_id, json_job),
                             "ResourceNotFoundException"))
    assert re.match(r"^job-[0-9a-f]{32}$", json_job), f"jobId has the wrong shape: {json_job!r}"

    copied = dl.copy_job_template(farmId=farm_id, queueId=queue_id, jobId=yaml_job,
                                  targetS3Location={"bucketName": bucket, "key": "out/pass.yaml"})
    assert copied["templateType"] == "YAML", f"templateType was {copied['templateType']!r}"
    body = s3.get_object(Bucket=bucket, Key="out/pass.yaml")["Body"].read().decode("utf-8")
    assert body == _YAML, f"the copied YAML template differs from the submitted one: {body!r}"

    copied = dl.copy_job_template(farmId=farm_id, queueId=queue_id, jobId=json_job,
                                  targetS3Location={"bucketName": bucket, "key": "out/flat.json"})
    assert copied["templateType"] == "JSON", f"templateType was {copied['templateType']!r}"
    body = s3.get_object(Bucket=bucket, Key="out/flat.json")["Body"].read().decode("utf-8")
    assert body == json_source, f"the copied JSON template differs from the submitted one: {body!r}"

    keys = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", []))
    assert keys == ["out/flat.json", "out/pass.yaml"], f"the bucket holds {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
