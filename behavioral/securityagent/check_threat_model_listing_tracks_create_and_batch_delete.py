"""threat-model-listing-tracks-create-and-batch-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "threat-model-listing-tracks-create-and-batch-delete"
GROUP = "threat-models"
SERVICES = ["securityagent"]

_TM_ID = re.compile(r"^tm-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_AS_ID = re.compile(r"^as-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_NEVER_CREATED = "tm-00000000-0000-4000-8000-000000000000"
_DOC_KEY = "scope/architecture.md"
_DOC = (
    b"# Payments platform\n\nA card payments API forwards charges to a ledger worker, which "
    b"settles them nightly into a reporting store.\n"
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx, iam, bucket: str, space_name: str) -> tuple[str, str]:
    """A role the agent assumes, allowed to read the scope document and write its job logs."""
    name = ctx.unique_name("sim2real-behav-tmlist-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "securityagent.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/scope/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/securityagent/{space_name}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="scope-and-logs", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="scope-and-logs"), "NoSuchEntity")
    )
    return name, arn


def _create_model(sa, space_id: str, role_arn: str, title: str, description: str, scope: list) -> dict:
    """CreateThreatModel, retried only while the new role cannot yet be assumed (IAM propagation)."""
    for attempt in range(10):
        try:
            return sa.create_threat_model(
                agentSpaceId=space_id,
                title=title,
                description=description,
                serviceRole=role_arn,
                scopeDocs=scope,
            )
        except ClientError as exc:
            message = exc.response["Error"]["Message"]
            if exc.response["Error"]["Code"] != "ValidationException" or "sts:AssumeRole" not in message:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2**attempt, 16))
    raise AssertionError("unreachable")


def _delete_models(sa, space_id: str, ids: list) -> None:
    """Batch-delete threat models; any failure other than not-found raises."""
    out = sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=ids)
    bad = [f for f in out.get("failed", []) if f.get("reason") != "Threat model not found"]
    if bad:
        raise AssertionError(f"BatchDeleteThreatModels left threat models behind: {bad!r}")


def _list_pages(sa, space_id: str) -> list:
    pages, token = [], None
    while True:
        kwargs = {"agentSpaceId": space_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = sa.list_threat_models(**kwargs)
        pages.append(page["threatModelSummaries"])
        token = page.get("nextToken")
        if not token:
            return pages
        assert len(pages) < 20, f"ListThreatModels kept paging past 20 pages: {pages!r}"


def _listed(sa, space_id: str) -> dict:
    return {s["threatModelId"]: s for page in _list_pages(sa, space_id) for s in page}


def _poll_listing(ctx, sa, space_id: str, want: set) -> dict:
    """Poll the listing until it holds exactly ``want``, under the check's remaining time."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        listed = _listed(sa, space_id)
        if set(listed) == want or time.monotonic() > deadline:
            return listed
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListThreatModels pages an agent space's threat models with their titles, BatchGetThreatModels
    echoes their settings, and a batch delete removes one model, reports an unknown id as a
    per-item failure, and leaves the other model listed."""
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-tmlist-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_DOC_KEY, Body=_DOC)
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=_DOC_KEY))

    space_name = ctx.unique_name("sim2real-behav-tmlist-space-")
    _, role_arn = _service_role(ctx, iam, bucket, space_name)
    space_id = sa.create_agent_space(
        name=space_name,
        awsResources={"iamRoles": [role_arn], "s3Buckets": [f"arn:aws:s3:::{bucket}"]},
        tags={"sim2real": CHECK},
    )["agentSpaceId"]
    ctx.on_cleanup(
        _teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException")
    )
    assert _AS_ID.match(space_id), f"CreateAgentSpace returned id {space_id!r}"

    before = sa.list_threat_models(agentSpaceId=space_id)["threatModelSummaries"]
    assert before == [], f"a new agent space already listed threat models: {before!r}"

    scope = [{"s3Location": f"s3://{bucket}/{_DOC_KEY}"}]
    wanted = {"payments-api": "Card charge intake", "ledger-worker": "Nightly settlement"}
    made = {}
    for title, description in wanted.items():
        out = _create_model(sa, space_id, role_arn, title, description, scope)
        model_id = out["threatModelId"]
        ctx.on_cleanup(lambda mid=model_id: _delete_models(sa, space_id, [mid]))
        assert _TM_ID.match(model_id), f"CreateThreatModel returned id {model_id!r}"
        echoed = (out.get("title"), out.get("description"), out.get("serviceRole"))
        assert echoed == (title, description, role_arn), f"CreateThreatModel echoed {echoed!r}"
        assert [d.get("s3Location") for d in out.get("scopeDocs", [])] == [scope[0]["s3Location"]], (
            f"CreateThreatModel echoed scopeDocs {out.get('scopeDocs')!r}"
        )
        made[title] = model_id
    assert made["payments-api"] != made["ledger-worker"], f"two creates shared one id: {made!r}"

    pages = _list_pages(sa, space_id)
    assert all(len(page) <= 1 for page in pages), f"maxResults=1 returned a larger page: {pages!r}"
    listed = _poll_listing(ctx, sa, space_id, set(made.values()))
    titles = {mid: s.get("title") for mid, s in listed.items()}
    assert titles == {mid: t for t, mid in made.items()}, f"ListThreatModels listed {titles!r}"

    got = sa.batch_get_threat_models(agentSpaceId=space_id, threatModelIds=list(made.values()))
    assert got.get("notFound", []) == [], f"BatchGetThreatModels reported {got.get('notFound')!r} missing"
    by_id = {m["threatModelId"]: m for m in got["threatModels"]}
    seen = {mid: (m.get("title"), m.get("description"), m.get("serviceRole")) for mid, m in by_id.items()}
    expected = {made[t]: (t, d, role_arn) for t, d in wanted.items()}
    assert seen == expected, f"BatchGetThreatModels returned {seen!r}, expected {expected!r}"

    gone, kept = made["payments-api"], made["ledger-worker"]
    deleted = sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[gone, _NEVER_CREATED])
    assert deleted.get("deleted") == [gone], f"BatchDeleteThreatModels deleted {deleted.get('deleted')!r}"
    failures = [(f.get("threatModelId"), f.get("reason")) for f in deleted.get("failed", [])]
    assert failures == [(_NEVER_CREATED, "Threat model not found")], (
        f"BatchDeleteThreatModels reported failures {failures!r}"
    )

    after = _poll_listing(ctx, sa, space_id, {kept})
    assert set(after) == {kept}, f"after deleting one model the listing held {sorted(after)!r}"
    assert after[kept].get("title") == "ledger-worker", f"the kept model now lists as {after[kept]!r}"

    reread = sa.batch_get_threat_models(agentSpaceId=space_id, threatModelIds=[gone, kept])
    assert reread.get("notFound") == [gone], f"BatchGetThreatModels notFound was {reread.get('notFound')!r}"
    assert [m["threatModelId"] for m in reread["threatModels"]] == [kept], (
        f"BatchGetThreatModels still returned {[m['threatModelId'] for m in reread['threatModels']]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
