"""update-threat-model-through-other-agent-space-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-threat-model-through-other-agent-space-rejected"
GROUP = "threat-models"
SERVICES = ["securityagent"]

_MODEL_ID = re.compile(r"^tm-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SPACE_ID = re.compile(r"^as-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_NOTE = "# Image resizer\n\nUploads land in a bucket; a function writes thumbnails beside them.\n"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_bucket(s3, bucket: str) -> None:
    try:
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for key in keys:
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused but returned {answer!r}")


def _create_model(sa, **kwargs) -> str:
    """CreateThreatModel, retried while IAM has not yet propagated the new role to the service."""
    for attempt in range(10):
        try:
            return sa.create_threat_model(**kwargs)["threatModelId"]
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "sts:AssumeRole" not in text or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    raise AssertionError("CreateThreatModel retries exhausted")


def _read(sa, space_id: str, model_id: str) -> dict:
    got = sa.batch_get_threat_models(agentSpaceId=space_id, threatModelIds=[model_id])
    assert not got.get("notFound") and len(got.get("threatModels", [])) == 1, (
        f"the model should read back once from its own space, got notFound={got.get('notFound')!r}"
    )
    return got["threatModels"][0]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A threat model is scoped to its agent space: UpdateThreatModel naming another agent space
    is refused as not found and changes nothing, while the same update through its own space succeeds.
    """
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-tmscope-").lower()
    create = {"Bucket": bucket}
    # us-east-1 takes no LocationConstraint; every other Region needs its own.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="resizer.md", Body=_NOTE.encode())
    doc = f"s3://{bucket}/resizer.md"

    role = ctx.unique_name("sim2real-behav-tmscope-role-")
    trust = {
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
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/resizer.md"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-note", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-note"), "NoSuchEntity"))

    resources = {"iamRoles": [role_arn], "s3Buckets": [f"arn:aws:s3:::{bucket}"]}
    home = sa.create_agent_space(name=ctx.unique_name("sim2real-behav-tmscope-a-"), awsResources=resources)[
        "agentSpaceId"
    ]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=home), "ResourceNotFoundException"))
    assert _SPACE_ID.match(home), f"agentSpaceId should look like as-<uuid>, got {home!r}"
    other = sa.create_agent_space(name=ctx.unique_name("sim2real-behav-tmscope-b-"), awsResources=resources)[
        "agentSpaceId"
    ]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=other), "ResourceNotFoundException"))
    assert _SPACE_ID.match(other), f"agentSpaceId should look like as-<uuid>, got {other!r}"
    assert other != home, "two agent spaces should get distinct ids"

    title = ctx.unique_name("sim2real-behav-resizer-")
    model_id = _create_model(sa, title=title, agentSpaceId=home, scopeDocs=[{"s3Location": doc}], serviceRole=role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: sa.batch_delete_threat_models(agentSpaceId=home, threatModelIds=[model_id]),
            "ResourceNotFoundException",
        )
    )
    assert _MODEL_ID.match(model_id), f"threatModelId should look like tm-<uuid>, got {model_id!r}"
    before = _read(sa, home, model_id)

    renamed = ctx.unique_name("sim2real-behav-resizer-renamed-")
    refused = _refusal(
        lambda: sa.update_threat_model(threatModelId=model_id, agentSpaceId=other, title=renamed)
    )
    assert refused == ("ResourceNotFoundException", "Threat model not found"), (
        f"an update through another agent space should be refused as not found, got {refused!r}"
    )
    unseen = sa.batch_get_threat_models(agentSpaceId=other, threatModelIds=[model_id])
    assert unseen.get("notFound") == [model_id] and not unseen.get("threatModels"), (
        f"the other agent space should not see the model, got notFound={unseen.get('notFound')!r}"
    )
    still = _read(sa, home, model_id)
    assert still["title"] == title, f"the refused update changed the title to {still['title']!r}"
    assert still["updatedAt"] == before["updatedAt"], (
        f"the refused update moved updatedAt: {before['updatedAt']!r} -> {still['updatedAt']!r}"
    )

    done = sa.update_threat_model(threatModelId=model_id, agentSpaceId=home, title=renamed)
    assert done.get("title") == renamed, f"the update through the model's own space returned {done.get('title')!r}"
    after = _read(sa, home, model_id)
    assert after["title"] == renamed, f"the update through the own space stored title {after['title']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
