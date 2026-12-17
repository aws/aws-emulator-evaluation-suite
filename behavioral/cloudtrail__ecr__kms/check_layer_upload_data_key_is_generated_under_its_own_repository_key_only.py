"""layer-upload-data-key-is-generated-under-its-own-repository-key-only."""

from __future__ import annotations

import datetime
import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-upload-data-key-is-generated-under-its-own-repository-key-only"
GROUP = "eventing"
SERVICES = ["cloudtrail", "ecr", "kms"]

_TRAIL_BUDGET_S = 900.0


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ecr_grants(kms, key_id: str) -> list[dict]:
    grants = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        grants.extend(g for g in page["Grants"] if "ecr" in g["GranteePrincipal"].lower())
    return grants


def _gone(ecr, repo: str) -> bool:
    try:
        ecr.describe_repositories(repositoryNames=[repo])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            return True
        raise
    return False


def _drop_repo(ecr, repo: str) -> None:
    ecr.delete_repository(repositoryName=repo, force=True)
    deadline = time.monotonic() + 60
    while not _gone(ecr, repo):
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {repo!r} still described 60 s after its delete")
        time.sleep(2)


def _encrypted_repo(ctx, ecr, kms, label: str) -> dict:
    """A key and a repository encrypted with it; the key is scheduled for deletion last."""
    meta = kms.create_key(
        Description=f"sim2real-xsvc ecr upload key {label}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]

    def _retire(kid=meta["KeyId"]) -> None:
        # ECR retires its grants once the repository is gone; the key goes after them.
        deadline = time.monotonic() + 50
        while _ecr_grants(kms, kid):
            if time.monotonic() > deadline:
                raise AssertionError("ECR grants still on the key 50 s after its repository went")
            time.sleep(2)
        kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)

    ctx.on_cleanup(_teardown(_retire, "NotFoundException"))
    repo = ctx.unique_name(f"sim2real-xsvc-gdk{label}-").lower()
    created = ecr.create_repository(
        repositoryName=repo,
        encryptionConfiguration={"encryptionType": "KMS", "kmsKey": meta["Arn"]},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["repository"]
    ctx.on_cleanup(_teardown(lambda: _drop_repo(ecr, repo), "RepositoryNotFoundException"))
    assert created["encryptionConfiguration"] == {"encryptionType": "KMS", "kmsKey": meta["Arn"]}, (
        f"repository {label} reports encryption {created['encryptionConfiguration']!r}"
    )
    return {"key": meta["Arn"], "name": repo, "arn": created["repositoryArn"]}


def _upload(ecr, repo: str, blob: bytes) -> None:
    """Upload ``blob`` as one layer."""
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload named {done['layerDigest']!r}, expected {digest!r}"
    )


def _data_keys(ct, key_arn: str, since) -> list[tuple[str, str, str]]:
    """``(keyId, aws:ecr:arn, object id)`` of each GenerateDataKey record naming the key."""
    rows = []
    kwargs = {
        "LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": key_arn}],
        "StartTime": since,
    }
    for _ in range(20):
        page = ct.lookup_events(**kwargs)
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("eventName") != "GenerateDataKey":
                continue
            params = record.get("requestParameters") or {}
            context = params.get("encryptionContext") or {}
            rows.append((
                params.get("keyId", ""), context.get("aws:ecr:arn", ""),
                context.get("aws:s3:arn", "").rsplit("/", 1)[-1],
            ))
        if not page.get("NextToken"):
            return rows
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("LookupEvents for the key paged past 20 pages")


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A layer pushed to a KMS-encrypted repository has its data key generated under that
    repository's key, in the repository's encryption context, and never under another's key.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/encryption-at-rest.html
    """
    ecr = ctx.client("ecr")
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    first = _encrypted_repo(ctx, ecr, kms, "a")
    second = _encrypted_repo(ctx, ecr, kms, "b")
    # Two layers into the first repository and one into the second: each pushed blob is
    # encrypted under its own data key, so the object ids per repository count the uploads.
    first["uploads"] = 2
    second["uploads"] = 1
    for n in range(first["uploads"]):
        _upload(ecr, first["name"], f"layer {n} of {first['name']}\n".encode())
    _upload(ecr, second["name"], f"layer of {second['name']}\n".encode())

    def _objects(rows, repo_arn):
        return {row[2] for row in rows if row[1] == repo_arn}

    left = ctx.time_left()
    budget = _TRAIL_BUDGET_S if left is None else max(30.0, min(_TRAIL_BUDGET_S, left - 120))
    deadline = time.monotonic() + budget
    interval = 2.0
    while True:
        seen = {r["key"]: _data_keys(ct, r["key"], since) for r in (first, second)}
        counts = {r["name"]: len(_objects(seen[r["key"]], r["arn"])) for r in (first, second)}
        if all(counts[r["name"]] >= r["uploads"] for r in (first, second)):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f} s CloudTrail holds GenerateDataKey records for "
                f"{counts!r} distinct objects per repository, expected 2 and 1; records per key "
                f"as (keyId, aws:ecr:arn, object id): {seen!r}"
            )
        # CloudTrail indexes records minutes after the call, so the poll backs off from 2 s.
        time.sleep(interval)
        interval = min(interval * 2, 60.0)

    expected = {first["name"]: first["uploads"], second["name"]: second["uploads"]}
    assert counts == expected, (
        f"distinct objects with a data key per repository are {counts!r}, expected {expected!r}"
    )
    for own in (first, second):
        crossed = [row for row in seen[own["key"]] if row[1] != own["arn"]]
        assert crossed == [], (
            f"one repository's key generated a data key outside that repository's encryption "
            f"context: {crossed!r}"
        )
        foreign = [row for row in seen[own["key"]] if row[0] != own["key"]]
        assert foreign == [], f"records looked up by one key name another keyId: {foreign!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
