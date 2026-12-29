"""list-threat-models-pages-match-unpaged-listing."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-threat-models-pages-match-unpaged-listing"
GROUP = "pagination"
SERVICES = ["securityagent"]

_SCOPE_KEY = "inputs/system-overview.md"
_SCOPE_BODY = (
    b"# Inventory service\n\nA REST front end accepts stock updates and queues them for a worker "
    b"that writes them to a relational store behind a private subnet.\n"
)
_TITLES = ("inventory-api", "stock-worker", "reporting-store")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SPACE_ID = re.compile(rf"as-{_UUID}")
_MODEL_ID = re.compile(rf"tm-{_UUID}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _agent_role(ctx, iam, bucket: str, space_name: str) -> str:
    """An IAM role the agent may assume to read the scope document and write its own logs."""
    role = ctx.unique_name("sim2real-behav-tmpage-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "securityagent.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/inputs/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/securityagent/{space_name}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-inputs", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-inputs"), "NoSuchEntity")
    )
    return arn


def _new_model(sa, space_id: str, role_arn: str, title: str, scope: list) -> str:
    """CreateThreatModel; a role IAM has not yet made assumable is retried, bounded at 10 attempts."""
    for attempt in range(10):
        try:
            return sa.create_threat_model(
                agentSpaceId=space_id, title=title, serviceRole=role_arn, scopeDocs=scope
            )["threatModelId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "sts:AssumeRole" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("CreateThreatModel retries ran out")


def _drop_model(sa, space_id: str, model_id: str) -> None:
    """BatchDeleteThreatModels for one id; a per-item failure other than not-found raises."""
    out = sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[model_id])
    left = [f for f in out.get("failed", []) if f.get("reason") != "Threat model not found"]
    if left:
        raise AssertionError(f"threat model {model_id} was not deleted: {left!r}")


def _walk(ctx, sa, space_id: str, page_size: int | None) -> tuple[list, list]:
    """Every ListThreatModels page of the space, following nextToken to its end."""
    pages, token = [], None
    while True:
        kwargs = {"agentSpaceId": space_id}
        if page_size is not None:
            kwargs["maxResults"] = page_size
        if token:
            kwargs["nextToken"] = token
        page = sa.list_threat_models(**kwargs)
        pages.append(page.get("threatModelSummaries", []))
        token = page.get("nextToken")
        if not token:
            return pages, [s for p in pages for s in p]
        left = ctx.time_left()
        assert left is None or left > 30, f"ListThreatModels still paging after {len(pages)} pages"


def _rows(items: list) -> list:
    return sorted((s["threatModelId"], s.get("title")) for s in items)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListThreatModels walked one model per page returns, without repeating any, exactly the
    threat models the unpaged walk returns for the agent space, each with its title."""
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-tmpage-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_SCOPE_KEY, Body=_SCOPE_BODY)
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=_SCOPE_KEY))

    space_name = ctx.unique_name("sim2real-behav-tmpage-space-")
    role_arn = _agent_role(ctx, iam, bucket, space_name)
    space_id = sa.create_agent_space(
        name=space_name,
        awsResources={"iamRoles": [role_arn], "s3Buckets": [f"arn:aws:s3:::{bucket}"]},
        tags={"sim2real": CHECK},
    )["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))
    assert isinstance(space_id, str) and _SPACE_ID.fullmatch(space_id), (
        f"CreateAgentSpace returned the id {space_id!r}, not as- and a UUID"
    )

    scope = [{"s3Location": f"s3://{bucket}/{_SCOPE_KEY}"}]
    made = {}
    for title in _TITLES:
        model_id = _new_model(sa, space_id, role_arn, title, scope)
        ctx.on_cleanup(lambda m=model_id: _drop_model(sa, space_id, m))
        assert isinstance(model_id, str) and _MODEL_ID.fullmatch(model_id), (
            f"CreateThreatModel returned the id {model_id!r}, not tm- and a UUID"
        )
        made[model_id] = title
    assert len(made) == len(_TITLES), f"three creates returned {len(made)} distinct ids"
    expected = sorted(made.items())

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90)))
    while True:
        _, unpaged = _walk(ctx, sa, space_id, None)
        if _rows(unpaged) == expected or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert _rows(unpaged) == expected, f"the unpaged walk listed {_rows(unpaged)!r}, expected {expected!r}"

    pages, paged = _walk(ctx, sa, space_id, 1)
    sizes = [len(p) for p in pages]
    assert all(n <= 1 for n in sizes), f"maxResults=1 returned pages of sizes {sizes!r}"
    ids = [s["threatModelId"] for s in paged]
    assert len(ids) == len(set(ids)), f"the one-per-page walk repeated a model: {ids!r}"
    assert _rows(paged) == _rows(unpaged), (
        f"the one-per-page walk listed {_rows(paged)!r}, the unpaged walk {_rows(unpaged)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
