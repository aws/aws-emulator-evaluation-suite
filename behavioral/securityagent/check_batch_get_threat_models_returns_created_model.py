"""batch-get-threat-models-returns-created-model."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-threat-models-returns-created-model"
GROUP = "state"
SERVICES = ["securityagent"]

_DESIGN = (
    "# Order intake service\n\n"
    "A public HTTPS API accepts orders, writes them to a queue and a worker stores them\n"
    "in a database. Operators read orders through an internal admin page.\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx, iam, name: str, bucket: str) -> str:
    """A role the agent space assumes, allowed to read the check's own bucket and write its logs."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "securityagent.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/securityagent/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-design-docs", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-design-docs"), "NoSuchEntity"
    ))
    return role["Arn"]


def _bucket_with_doc(ctx, s3, bucket: str, key: str) -> None:
    """The check's own bucket holding one design document it writes."""
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_DESIGN.encode(), ContentType="text/markdown")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey", "NoSuchBucket"))


def _create_threat_model(ctx, sa, **kwargs) -> dict:
    """CreateThreatModel, retried while IAM has not yet made the new role assumable (bounded)."""
    delay = 2.0
    for attempt in range(8):
        try:
            return sa.create_threat_model(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and err.get("Message", "").startswith(
                "Failed to validate service role"
            )
            if not propagating or attempt == 7 or ctx.time_left() < 120:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """BatchGetThreatModels returns a created threat model with its title, role, scope document and
    default log group, lists an id never created under notFound, and after BatchDeleteThreatModels
    reports the deleted id as notFound too.
    """
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-tm-")
    bucket = base.lower()
    key = "design/order-intake.md"

    role_arn = _service_role(ctx, iam, base, bucket)
    _bucket_with_doc(ctx, s3, bucket, key)

    space = sa.create_agent_space(
        name=base,
        description="threat model owner",
        awsResources={"iamRoles": [role_arn], "s3Buckets": [f"arn:aws:s3:::{bucket}"]},
        tags={"sim2real": CHECK},
    )
    space_id = space["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    doc_uri = f"s3://{bucket}/{key}"
    title = f"{base}-orders"
    created = _create_threat_model(
        ctx, sa,
        agentSpaceId=space_id,
        title=title,
        description="order intake API and its worker",
        scopeDocs=[{"s3Location": doc_uri}],
        serviceRole=role_arn,
    )
    tm_id = created["threatModelId"]
    ctx.on_cleanup(_teardown(
        lambda: sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[tm_id]),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"tm-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", tm_id), (
        f"threatModelId has an unexpected shape: {tm_id!r}"
    )

    missing = "tm-00000000-0000-0000-0000-000000000000"
    got = sa.batch_get_threat_models(agentSpaceId=space_id, threatModelIds=[tm_id, missing])
    models = got["threatModels"]
    assert [m["threatModelId"] for m in models] == [tm_id], (
        f"expected exactly the created model, got ids {[m.get('threatModelId') for m in models]!r}"
    )
    model = models[0]
    assert model["agentSpaceId"] == space_id, f"agentSpaceId was {model['agentSpaceId']!r}"
    assert model["title"] == title, f"title was {model['title']!r}, expected {title!r}"
    assert model["description"] == "order intake API and its worker", (
        f"description was {model.get('description')!r}"
    )
    assert model["serviceRole"] == role_arn, f"serviceRole was {model.get('serviceRole')!r}"
    assert [d.get("s3Location") for d in model["scopeDocs"]] == [doc_uri], (
        f"scopeDocs were {model.get('scopeDocs')!r}, expected the one design document"
    )
    # With no logConfig given, the model logs under the agent space's name and its own id.
    log_group = model["logConfig"]["logGroup"]
    assert log_group == f"/aws/securityagent/{base}/{tm_id}", f"default log group was {log_group!r}"
    assert got["notFound"] == [missing], f"notFound was {got['notFound']!r}, expected [{missing!r}]"

    deleted = sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[tm_id])
    assert deleted["deleted"] == [tm_id], f"deleted was {deleted.get('deleted')!r}"
    assert deleted["failed"] == [], f"failed was {deleted.get('failed')!r}"

    after = sa.batch_get_threat_models(agentSpaceId=space_id, threatModelIds=[tm_id])
    assert after["threatModels"] == [], f"a deleted model still reads back: {after['threatModels']!r}"
    assert after["notFound"] == [tm_id], f"notFound after delete was {after['notFound']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
