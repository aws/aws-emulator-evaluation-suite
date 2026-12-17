"""entities-and-sentiment-jobs-match-synchronous-answers."""

from __future__ import annotations

import io
import json
import re
import tarfile
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "entities-and-sentiment-jobs-match-synchronous-answers"
GROUP = "async-analysis"
SERVICES = ["comprehend", "s3", "iam"]

_JOB_BUDGET_S = 1500
_SETTLE_BUDGET_S = 600
_DOCS = [
    "Martha Rivera opened a bakery in Lisbon last spring and it is wonderful.",
    "The train from Vienna to Prague was late, dirty and the staff were rude.",
    "Richard Roe joined Example Corp in Toronto as a data engineer.",
]
# Line 0 praises and line 1 complains, so their labels are fixed; line 2 is factual, so its label
# is not graded.
_POLAR_LINES = (0, 1)
# The names every answer must carry, and the only entity types compared across the two answers.
_NAMES = (
    ("Martha Rivera", "Lisbon"),
    ("Vienna", "Prague"),
    ("Richard Roe", "Example Corp", "Toronto"),
)
_NAMED_TYPES = frozenset({"PERSON", "LOCATION", "ORGANIZATION"})
_ACTIVE = ("SUBMITTED", "IN_PROGRESS")
_KINDS = {
    "entities": (
        "start_entities_detection_job",
        "describe_entities_detection_job",
        "EntitiesDetectionJobProperties",
        "stop_entities_detection_job",
    ),
    "sentiment": (
        "start_sentiment_detection_job",
        "describe_sentiment_detection_job",
        "SentimentDetectionJobProperties",
        "stop_sentiment_detection_job",
    ),
}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-cmp-async-").lower()
    request = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(lambda b=name: _empty_then_delete(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_then_delete(s3, bucket):
    def undo():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    _gone_ok(undo, "NoSuchBucket")


def _make_access_role(ctx, iam, bucket):
    """A role Comprehend assumes to read the documents and write results in the check's bucket."""
    name = ctx.unique_name("sim2real-cmp-async-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "comprehend.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _delete_role(iam, n))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-io", PolicyDocument=json.dumps(access))
    return arn


def _delete_role(iam, name):
    _gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-io"), "NoSuchEntity")
    _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _describe(comprehend, kind, job_id):
    _, describe, key, _ = _KINDS[kind]
    return getattr(comprehend, describe)(JobId=job_id)[key]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_terminal(ctx, comprehend, kind, job_id, budget_s):
    """Poll the job until it leaves its running states, within the time the runner allows."""
    deadline = time.monotonic() + _budget_s(ctx, budget_s)
    delay = 2.0
    while True:
        props = _describe(comprehend, kind, job_id)
        if props["JobStatus"] not in _ACTIVE + ("STOP_REQUESTED",):
            return props
        if time.monotonic() > deadline:
            message = f"{kind} job still {props['JobStatus']} when its wait ran out"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        # poll-interval: an analysis job runs for minutes; back off from 2 s to 20 s
        time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
        delay = min(delay * 2, 20.0)


def _settle_job(ctx, comprehend, kind, job_id):
    """Stop the job if it is still running and wait until it is terminal, so its role outlives it."""
    if _describe(comprehend, kind, job_id)["JobStatus"] in _ACTIVE:
        stop = getattr(comprehend, _KINDS[kind][3])
        _gone_ok(lambda: stop(JobId=job_id), "JobNotFoundException")
    _wait_terminal(ctx, comprehend, kind, job_id, _SETTLE_BUDGET_S)


def _start(ctx, comprehend, kind, bucket, role_arn):
    """Start one job on the shared input, retrying only while the new role is not yet assumable."""
    request = {
        "InputDataConfig": {
            "S3Uri": f"s3://{bucket}/in/docs.txt",
            "InputFormat": "ONE_DOC_PER_LINE",
        },
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}/out-{kind}/"},
        "DataAccessRoleArn": role_arn,
        "JobName": ctx.unique_name(f"sim2real-{kind}-"),
        "LanguageCode": "en",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    start = getattr(comprehend, _KINDS[kind][0])
    for attempt in range(7):
        try:
            return start(**request)["JobId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            # IAM exposes no propagation signal: back off and try the start again
            time.sleep(min(2**attempt, 20))
    return start(**request)["JobId"]


def _job_lines(s3, bucket, props):
    """The job's result records keyed by input line number, read from its output.tar.gz."""
    out = urlparse(props["OutputDataConfig"]["S3Uri"])
    assert out.scheme == "s3" and out.netloc == bucket, f"output went to {out.geturl()!r}"
    archive = s3.get_object(Bucket=bucket, Key=out.path.lstrip("/"))["Body"].read()
    records = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar.getmembers():
            handle = tar.extractfile(member) if member.isfile() else None
            if handle is None:
                continue
            for line in handle.read().decode("utf-8").splitlines():
                if line.strip():
                    record = json.loads(line)
                    records[int(record["Line"])] = record
    return records


def _named(entities):
    """The (Type, Text) pairs of the person, location and organization entities."""
    return {(e["Type"], e["Text"]) for e in entities if e["Type"] in _NAMED_TYPES}


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Entities and sentiment jobs over a one-document-per-line file return, for every line, the
    person, location and organization names DetectEntities finds in it, and on the clearly polar
    lines the same sentiment label as DetectSentiment.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/how-async.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")
    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="in/docs.txt", Body=("\n".join(_DOCS) + "\n").encode("utf-8"))
    role_arn = _make_access_role(ctx, iam, bucket)
    # fixed-wait: IAM exposes no signal that a new role is assumable; the start retries as well
    time.sleep(10)

    jobs = {}
    for kind in _KINDS:
        jobs[kind] = _start(ctx, comprehend, kind, bucket, role_arn)
        ctx.on_cleanup(lambda k=kind, j=jobs[kind]: _settle_job(ctx, comprehend, k, j))
        assert re.fullmatch(r"[0-9a-f]{32}", jobs[kind]), (
            f"the {kind} job's JobId is not 32 lowercase hex characters: {jobs[kind]!r}"
        )

    sync_named = [
        _named(comprehend.detect_entities(Text=d, LanguageCode="en")["Entities"]) for d in _DOCS
    ]
    sync_labels = [
        comprehend.detect_sentiment(Text=d, LanguageCode="en")["Sentiment"] for d in _DOCS
    ]
    for n, names in enumerate(_NAMES):
        texts = {text for _, text in sync_named[n]}
        assert set(names) <= texts, (
            f"DetectEntities on line {n} named {sorted(sync_named[n])!r}, missing {sorted(set(names) - texts)!r}"
        )
    assert sync_labels[0] == "POSITIVE" and sync_labels[1] == "NEGATIVE", (
        f"synchronous labels for the praise and the complaint were {sync_labels!r}"
    )

    finals = {
        kind: _wait_terminal(ctx, comprehend, kind, jobs[kind], _JOB_BUDGET_S) for kind in _KINDS
    }
    for kind, props in finals.items():
        assert props["JobStatus"] == "COMPLETED", (
            f"{kind} job ended {props['JobStatus']!r}: {props.get('Message')!r}"
        )

    entity_lines = _job_lines(s3, bucket, finals["entities"])
    sentiment_lines = _job_lines(s3, bucket, finals["sentiment"])
    expected_lines = set(range(len(_DOCS)))
    assert set(entity_lines) == expected_lines, f"entities output lines {sorted(entity_lines)!r}"
    assert set(sentiment_lines) == expected_lines, (
        f"sentiment output lines {sorted(sentiment_lines)!r}"
    )
    for n, doc in enumerate(_DOCS):
        job_named = _named(entity_lines[n]["Entities"])
        shared = job_named & sync_named[n]
        texts = {text for _, text in shared}
        assert set(_NAMES[n]) <= texts, (
            f"line {n} ({doc!r}): names both answers type alike are {sorted(shared)!r}; job "
            f"{sorted(job_named)!r}, DetectEntities {sorted(sync_named[n])!r}"
        )
        if n not in _POLAR_LINES:
            continue
        label = sentiment_lines[n]["Sentiment"]
        assert label == sync_labels[n], (
            f"line {n} ({doc!r}): job sentiment {label!r} != DetectSentiment {sync_labels[n]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
