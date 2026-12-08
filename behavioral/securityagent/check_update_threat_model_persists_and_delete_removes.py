"""update-threat-model-persists-and-delete-removes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-threat-model-persists-and-delete-removes"
GROUP = "threat-models"
SERVICES = ["securityagent"]

_SCOPE_V1 = "# Payments ledger\n\nA queue feeds a worker that appends entries to a ledger table.\n"
_SCOPE_V2 = "# Payments ledger v2\n\nThe worker now also emits a daily settlement file to storage.\n"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    try:
        contents = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for item in contents:
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _error(fn) -> tuple:
    """(code, message) of the refusal; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _new_model(sa, **kwargs) -> dict:
    """CreateThreatModel, retried while IAM has not yet propagated the new role to the service."""
    for attempt in range(10):
        try:
            return sa.create_threat_model(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "sts:AssumeRole" not in msg or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    raise AssertionError("CreateThreatModel retries exhausted")


def _summaries(sa, space_id: str) -> dict:
    by_id, token = {}, None
    for _ in range(20):
        kwargs = {"agentSpaceId": space_id}
        if token:
            kwargs["nextToken"] = token
        page = sa.list_threat_models(**kwargs)
        for item in page.get("threatModelSummaries", []):
            by_id[item["threatModelId"]] = item
        token = page.get("nextToken")
        if not token:
            return by_id
    raise AssertionError("ListThreatModels kept paging past 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateThreatModel replaces the title, description and scope documents, which
    BatchGetThreatModels and ListThreatModels then report with createdAt kept; after
    BatchDeleteThreatModels the model reads as not found and can no longer be updated.
    """
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-tmupd-").lower()
    spec = {"Bucket": bucket}
    # us-east-1 takes no LocationConstraint; every other Region needs its own.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="scope/v1.md", Body=_SCOPE_V1.encode())
    s3.put_object(Bucket=bucket, Key="scope/v2.md", Body=_SCOPE_V2.encode())
    v1_uri, v2_uri = f"s3://{bucket}/scope/v1.md", f"s3://{bucket}/scope/v2.md"

    role = ctx.unique_name("sim2real-behav-tmupd-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "securityagent.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(assume), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_docs = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/scope/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-scope", PolicyDocument=json.dumps(read_docs))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-scope"), "NoSuchEntity"))

    space_id = sa.create_agent_space(
        name=ctx.unique_name("sim2real-behav-tmupd-space-"),
        awsResources={"iamRoles": [role_arn], "s3Buckets": [f"arn:aws:s3:::{bucket}"]},
    )["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    first_title = ctx.unique_name("sim2real-behav-ledger-")
    made = _new_model(
        sa,
        title=first_title,
        agentSpaceId=space_id,
        description="ledger worker, first draft",
        scopeDocs=[{"s3Location": v1_uri}],
        serviceRole=role_arn,
    )
    model_id = made["threatModelId"]
    ctx.on_cleanup(
        _teardown(
            lambda: sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[model_id]),
            "ResourceNotFoundException",
        )
    )
    assert model_id.startswith("tm-") and len(model_id) == 39, f"threatModelId should be tm-<uuid>: {model_id!r}"

    new_title = ctx.unique_name("sim2real-behav-ledger-v2-")
    updated = sa.update_threat_model(
        threatModelId=model_id,
        agentSpaceId=space_id,
        title=new_title,
        description="ledger worker with settlement export",
        scopeDocs=[{"s3Location": v1_uri}, {"s3Location": v2_uri}],
        serviceRole=role_arn,
    )
    assert updated["threatModelId"] == model_id, f"update answered for {updated['threatModelId']!r}"
    assert updated.get("title") == new_title, f"update output title {updated.get('title')!r}"
    assert updated.get("serviceRole") == role_arn, "the update output should echo the service role"

    got = sa.batch_get_threat_models(agentSpaceId=space_id, threatModelIds=[model_id])
    assert not got.get("notFound"), f"the updated model read back as not found: {got.get('notFound')!r}"
    stored = got["threatModels"][0]
    assert stored["title"] == new_title, f"stored title {stored['title']!r}, expected {new_title!r}"
    assert stored.get("description") == "ledger worker with settlement export", (
        f"stored description {stored.get('description')!r}"
    )
    assert stored.get("scopeDocs") == [{"s3Location": v1_uri}, {"s3Location": v2_uri}], (
        f"stored scopeDocs {stored.get('scopeDocs')!r}"
    )
    assert stored.get("serviceRole") == role_arn, "the stored service role is not the one sent"
    assert stored["createdAt"] == made["createdAt"], (
        f"createdAt moved on update: {made['createdAt']!r} -> {stored['createdAt']!r}"
    )
    assert stored["updatedAt"] >= made["updatedAt"], (
        f"updatedAt went backwards: {made['updatedAt']!r} -> {stored['updatedAt']!r}"
    )

    listed = _summaries(sa, space_id)
    assert model_id in listed, f"ListThreatModels omits the model; it lists {len(listed)} model(s)"
    assert listed[model_id]["title"] == new_title, f"listed title {listed[model_id]['title']!r}"

    removed = sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[model_id])
    assert removed.get("deleted") == [model_id], f"BatchDeleteThreatModels deleted {removed.get('deleted')!r}"
    assert not removed.get("failed"), f"BatchDeleteThreatModels reported failures {removed.get('failed')!r}"

    gone = sa.batch_get_threat_models(agentSpaceId=space_id, threatModelIds=[model_id])
    assert gone.get("notFound") == [model_id], f"deleted model should read as notFound, got {gone!r}"
    assert not gone.get("threatModels"), f"deleted model still returned: {len(gone.get('threatModels'))}"
    assert model_id not in _summaries(sa, space_id), "ListThreatModels still lists the deleted model"
    refused = _error(lambda: sa.update_threat_model(threatModelId=model_id, agentSpaceId=space_id, title=first_title))
    assert refused == ("ResourceNotFoundException", "Threat model not found"), (
        f"updating a deleted model should be refused as not found, got {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
