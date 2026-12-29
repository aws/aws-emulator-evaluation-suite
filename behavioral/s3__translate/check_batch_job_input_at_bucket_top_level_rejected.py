"""batch-job-input-at-bucket-top-level-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-job-input-at-bucket-top-level-rejected"
GROUP = "batch-input"
SERVICES = ["s3", "translate"]

_TEXT = "Fresh bread has been sold at the corner bakery since 1874."
# A year passes through translation unchanged, so each output carries it from the source.
_MARK = "1874"
_TARGETS = ["de", "it"]
_FINISHED = {"COMPLETED", "COMPLETED_WITH_ERROR", "FAILED", "STOPPED"}
# A small batch job takes minutes; its stop request can take as long to settle.
_JOB_BUDGET_S = 1500.0
_STOP_WAIT_S = 900.0


def _gone(undo, *missing):
    """Cleanup that runs ``undo`` and accepts only the resource's own not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _go


def _status(translate, job_id: str) -> str:
    return translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]["JobStatus"]


def _no_live_job(translate, jobs: list[str]) -> None:
    """Raise rather than delete what a job still running may read or write."""
    live = {j: s for j in jobs if (s := _status(translate, j)) not in _FINISHED}
    if live:
        raise AssertionError(f"left in place: {len(live)} job(s) not finished, statuses {sorted(live.values())!r}")


def _retire(translate, jobs: list[str]) -> None:
    """Stop every job still running and wait until each reaches a terminal status."""
    for j in jobs:
        if _status(translate, j) not in _FINISHED:
            translate.stop_text_translation_job(JobId=j)
    deadline = time.monotonic() + _STOP_WAIT_S
    for j in jobs:
        while (s := _status(translate, j)) not in _FINISHED:
            if time.monotonic() > deadline:
                raise AssertionError(f"a job is still {s!r} after the stop request")
            time.sleep(2)


def _own_bucket(ctx, s3, translate, jobs: list[str]) -> str:
    name = ctx.unique_name("sim2real-xsvc-trl-top-").lower()
    req = {"Bucket": name}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)

    def _drop(b=name) -> None:
        _no_live_job(translate, jobs)
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=b):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=b, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=b)

    ctx.on_cleanup(_gone(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _reader_role(ctx, iam, translate, jobs: list[str], source: str, sink: str) -> str:
    """A Translate role reading all of ``source`` and reading and writing ``sink``."""
    name = ctx.unique_name("sim2real-xsvc-trl-top-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "translate.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role(n=name) -> None:
        _no_live_job(translate, jobs)
        iam.delete_role(RoleName=n)

    ctx.on_cleanup(_gone(_drop_role, "NoSuchEntity"))
    rules = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": [
                f"arn:aws:s3:::{source}", f"arn:aws:s3:::{sink}"]},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [
                f"arn:aws:s3:::{source}/*", f"arn:aws:s3:::{sink}/*"]},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{sink}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="objects", PolicyDocument=json.dumps(rules))

    def _drop_policy(n=name) -> None:
        _no_live_job(translate, jobs)
        iam.delete_role_policy(RoleName=n, PolicyName="objects")

    ctx.on_cleanup(_gone(_drop_policy, "NoSuchEntity"))
    return arn


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _start_after_role_settles(translate, **request) -> dict:
    """Start the job, retrying while a new role is still refused by Translate."""
    nap = 2.0
    for attempt in range(10):
        try:
            return translate.start_text_translation_job(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 20.0)
    raise AssertionError("unreachable")


def _jobs_named(translate, job_name: str) -> list[str]:
    ids: list[str] = []
    token = None
    while True:
        kw = {"Filter": {"JobName": job_name}}
        if token:
            kw["NextToken"] = token
        page = translate.list_text_translation_jobs(**kw)
        ids.extend(j["JobId"] for j in page["TextTranslationJobPropertiesList"])
        token = page.get("NextToken")
        if not token:
            return ids


def _final(ctx, translate, job_id: str) -> dict:
    left = ctx.time_left()
    left = _JOB_BUDGET_S if left is None else left
    deadline = time.monotonic() + max(30.0, min(_JOB_BUDGET_S, left - 120.0))
    while True:
        props = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]
        if props["JobStatus"] in _FINISHED:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} when the time ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartTextTranslationJob refuses input at a bucket's top level and starts no job; the same
    document in a folder translates to `<target>.<name>` under the job's described output URI.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/async-prereqs.html
    Reference: https://docs.aws.amazon.com/translate/latest/dg/async-results.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    translate = ctx.client("translate")
    jobs: list[str] = []

    # Output goes to its own bucket, so the input location is the only thing the refusal judges.
    source, sink = _own_bucket(ctx, s3, translate, jobs), _own_bucket(ctx, s3, translate, jobs)
    role_arn = _reader_role(ctx, iam, translate, jobs, source, sink)
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/sim2real-xsvc-trl-top-.+", role_arn), (
        f"role ARN has an unexpected shape: {role_arn!r}")

    s3.put_object(Bucket=source, Key="loose.txt", Body=_TEXT.encode("utf-8"), ContentType="text/plain")
    s3.put_object(Bucket=source, Key="docs/loose.txt", Body=_TEXT.encode("utf-8"),
                  ContentType="text/plain")
    requested_out = f"s3://{sink}/results/"
    common = {
        "OutputDataConfig": {"S3Uri": requested_out},
        "DataAccessRoleArn": role_arn,
        "SourceLanguageCode": "en",
        "TargetLanguageCodes": _TARGETS,
    }

    control_name = ctx.unique_name("sim2real-xsvc-trl-top-ok-")
    started = _start_after_role_settles(
        translate, JobName=control_name, ClientToken=uuid.uuid4().hex,
        InputDataConfig={"S3Uri": f"s3://{source}/docs/", "ContentType": "text/plain"}, **common)
    jobs.append(started["JobId"])
    # Registered after the buckets and role, so it runs before their guarded deletes.
    ctx.on_cleanup(lambda: _retire(translate, jobs))
    control_id = started["JobId"]
    assert re.fullmatch(r"[0-9a-f]{32}", control_id), f"job id has an unexpected shape: {control_id!r}"

    refused_name = ctx.unique_name("sim2real-xsvc-trl-top-no-")
    got = _refusal(lambda: translate.start_text_translation_job(
        JobName=refused_name, ClientToken=uuid.uuid4().hex,
        InputDataConfig={"S3Uri": f"s3://{source}/", "ContentType": "text/plain"}, **common))
    assert got == (
        "InvalidRequestException",
        "INPUT_S3_URI_INVALID: The provided input S3 URI does not have a specific input prefix folder.",
    ), f"a top-level input location gave {got!r}"
    leaked = _jobs_named(translate, refused_name)
    jobs.extend(leaked)
    assert leaked == [], f"{len(leaked)} job(s) exist under the refused request's name"

    props = _final(ctx, translate, control_id)
    assert props["JobStatus"] == "COMPLETED", (
        f"control job ended {props['JobStatus']!r} with message {props.get('Message')!r}")
    described = props["OutputDataConfig"]["S3Uri"]
    out = urlparse(described)
    assert out.scheme == "s3" and out.netloc == sink and described.startswith(requested_out), (
        f"described output location {described!r} is not inside the requested {requested_out!r}")
    base = out.path.lstrip("/")
    if not base.endswith("/"):
        base += "/"

    found: set[str] = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=sink, Prefix=base):
        found.update(o["Key"][len(base):] for o in page.get("Contents", []))
    want = {f"{t}.loose.txt" for t in _TARGETS}
    want |= {f"details/{t}.auxiliary-translation-details.json" for t in _TARGETS}
    assert found == want, f"objects under the described location were {sorted(found)!r}, expected {sorted(want)!r}"
    bodies: dict[str, str] = {}
    for t in _TARGETS:
        body = s3.get_object(Bucket=sink, Key=f"{base}{t}.loose.txt")["Body"].read().decode("utf-8").strip()
        assert _MARK in body and body != _TEXT, (
            f"{t}.loose.txt reads {body!r}, expected a {t} translation of the source keeping {_MARK!r}")
        bodies[t] = body
        details = json.loads(s3.get_object(
            Bucket=sink, Key=f"{base}details/{t}.auxiliary-translation-details.json")["Body"].read())
        pairs = {(d["sourceFile"], d["targetFile"]) for d in details["details"]}
        assert pairs == {("loose.txt", f"{t}.loose.txt")}, (
            f"the {t} details file maps source to target files as {sorted(pairs)!r}")
    assert len(set(bodies.values())) == len(_TARGETS), f"the targets' outputs are not distinct: {bodies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
