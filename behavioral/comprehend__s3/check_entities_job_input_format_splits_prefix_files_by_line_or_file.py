"""entities-job-input-format-splits-prefix-files-by-line-or-file."""

from __future__ import annotations

import io
import json
import re
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "entities-job-input-format-splits-prefix-files-by-line-or-file"
GROUP = "async-entities"
SERVICES = ["comprehend", "s3"]

# Two objects share the key prefix "docs/memo-"; a third under docs/ does not and must be ignored.
_MATCHED = {
    "memo-north.txt": [
        "Priya Raman opened the clinic in Portland last spring.",
        "The board met in Denver to approve the budget.",
    ],
    "memo-south.txt": [
        "Tomas Varga flew to Lisbon for the conference.",
        "Amazon shipped the replacement parts on Monday.",
    ],
}
_UNMATCHED_KEY = "docs/notes-east.txt"
_UNMATCHED = "Helena Ruiz drove from Boston to Chicago.\n"
_RUNNING = ("SUBMITTED", "IN_PROGRESS", "STOP_REQUESTED")
_JOB_BUDGET_S = 1500.0
_SETTLE_BUDGET_S = 600.0


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wipe_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role):
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="docs-io"), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _job_role(ctx, iam, bucket):
    role = ctx.unique_name("sim2real-xsvc-entfmt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="docs-io", PolicyDocument=json.dumps(grant))
    return arn


def _cap(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _props(comprehend, job_id):
    return comprehend.describe_entities_detection_job(JobId=job_id)[
        "EntitiesDetectionJobProperties"
    ]


def _await_end(ctx, comprehend, job_id, cap_s):
    """Poll the job until it leaves its running states; raise when the wait runs out."""
    deadline = time.monotonic() + _cap(ctx, cap_s)
    pause = 2.0
    while True:
        props = _props(comprehend, job_id)
        if props["JobStatus"] not in _RUNNING:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"entities job still {props['JobStatus']!r} when the wait ran out")
        # poll-interval: an analysis job runs for minutes; back off from 2 s to 15 s
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _wind_down(ctx, comprehend, job_id):
    """Stop the job if it still runs and wait for a terminal state, so its role outlives it."""
    if _props(comprehend, job_id)["JobStatus"] in ("SUBMITTED", "IN_PROGRESS"):
        _teardown(lambda: comprehend.stop_entities_detection_job(JobId=job_id),
                  "JobNotFoundException")()
    _await_end(ctx, comprehend, job_id, _SETTLE_BUDGET_S)


def _start(comprehend, request):
    """Start the job; a role IAM has not yet propagated to Comprehend is refused for a while."""
    for attempt in range(8):
        try:
            return comprehend.start_entities_detection_job(**request)["JobId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            # IAM exposes no propagation signal: back off, then start again
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


def _result_records(s3, props):
    """Every record in the job's output.tar.gz."""
    loc = urlparse(props["OutputDataConfig"]["S3Uri"])
    archive = s3.get_object(Bucket=loc.netloc, Key=loc.path.lstrip("/"))["Body"].read()
    found = []
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            for raw in tar.extractfile(member).read().decode("utf-8").splitlines():
                if raw.strip():
                    found.append(json.loads(raw))
    return found


def _check_spans(record, document, where):
    entities = record["Entities"]
    assert entities, f"{where}: no entities reported for a document naming people and places"
    for ent in entities:
        piece = document[ent["BeginOffset"]:ent["EndOffset"]]
        assert piece == ent["Text"], (
            f"{where}: offsets {ent['BeginOffset']}-{ent['EndOffset']} slice {piece!r}, "
            f"but the entity text is {ent['Text']!r}"
        )
    return {ent["Text"] for ent in entities}


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entities job over an S3 key prefix reads every object that starts with it and nothing else;
    ONE_DOC_PER_LINE reports one record per line, ONE_DOC_PER_FILE one per file with file offsets.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/class-inputs-async.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")

    bucket = ctx.unique_name("sim2real-xsvc-entfmt-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _wipe_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    bodies = {}
    for name, lines in _MATCHED.items():
        bodies[name] = "\n".join(lines) + "\n"
        s3.put_object(Bucket=bucket, Key=f"docs/{name}", Body=bodies[name].encode("utf-8"))
    s3.put_object(Bucket=bucket, Key=_UNMATCHED_KEY, Body=_UNMATCHED.encode("utf-8"))

    role_arn = _job_role(ctx, iam, bucket)
    # fixed-wait: IAM exposes no signal that a new role is assumable; the start retries as well
    time.sleep(10)

    jobs = {}
    for fmt, out in (("ONE_DOC_PER_LINE", "by-line"), ("ONE_DOC_PER_FILE", "by-file")):
        jobs[fmt] = _start(comprehend, {
            "InputDataConfig": {"S3Uri": f"s3://{bucket}/docs/memo-", "InputFormat": fmt},
            "OutputDataConfig": {"S3Uri": f"s3://{bucket}/{out}/"},
            "DataAccessRoleArn": role_arn,
            "JobName": ctx.unique_name(f"sim2real-xsvc-{out}-"),
            "LanguageCode": "en",
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        })
        ctx.on_cleanup(lambda j=jobs[fmt]: _wind_down(ctx, comprehend, j))
        assert re.fullmatch(r"[0-9a-f]{32}", jobs[fmt]), (
            f"the {fmt} start returned a JobId of {len(jobs[fmt])} chars, not 32 hex digits"
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        finals = dict(zip(jobs, pool.map(
            lambda j: _await_end(ctx, comprehend, j, _JOB_BUDGET_S), jobs.values())))
    for fmt, props in finals.items():
        assert props["JobStatus"] == "COMPLETED", (
            f"{fmt} job ended {props['JobStatus']!r}: {props.get('Message')!r}"
        )
        assert props["InputDataConfig"]["InputFormat"] == fmt, (
            f"the {fmt} job reports InputFormat {props['InputDataConfig']['InputFormat']!r}"
        )

    per_line = _result_records(s3, finals["ONE_DOC_PER_LINE"])
    seen = sorted((rec.get("File"), rec.get("Line")) for rec in per_line)
    want = sorted((name, i) for name, lines in _MATCHED.items() for i in range(len(lines)))
    assert seen == want, f"ONE_DOC_PER_LINE records are {seen!r}, expected {want!r}"
    for rec in per_line:
        line = _MATCHED[rec["File"]][rec["Line"]]
        _check_spans(rec, line, f"{rec['File']} line {rec['Line']}")

    per_file = _result_records(s3, finals["ONE_DOC_PER_FILE"])
    files = sorted(rec.get("File") for rec in per_file)
    assert files == sorted(_MATCHED), f"ONE_DOC_PER_FILE records name {files!r}"
    lined = [rec["File"] for rec in per_file if "Line" in rec]
    assert lined == [], f"ONE_DOC_PER_FILE records carry a Line field for {lined!r}"
    for rec in per_file:
        texts = _check_spans(rec, bodies[rec["File"]], f"{rec['File']} as one document")
        # an entity on the second line is located by its offset into the whole file
        second = _MATCHED[rec["File"]][1]
        later = [
            e for e in rec["Entities"]
            if e["BeginOffset"] > len(_MATCHED[rec["File"]][0]) and e["Text"] in second
        ]
        assert later, (
            f"{rec['File']}: no entity offset falls in the second line; entities were {sorted(texts)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
