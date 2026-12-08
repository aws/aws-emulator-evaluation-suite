"""create-threat-model-unlisted-service-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-threat-model-unlisted-service-role-rejected"
GROUP = "threat-models"
SERVICES = ["securityagent"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SPACE_ID = re.compile(rf"^as-{_UUID}$")
_MODEL_ID = re.compile(rf"^tm-{_UUID}$")
_SCOPE = "scope/warehouse.md"
_SCOPE_BODY = b"# Warehouse API\n\nHandheld scanners report pallet moves to a stock ledger.\n"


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


def _remove_models(sa, space_id: str, ids: list) -> None:
    out = sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=ids)
    stuck = [f for f in out.get("failed", []) if f.get("reason") != "Threat model not found"]
    if stuck:
        raise AssertionError(f"threat models were not deleted: {stuck!r}")


def _agent_role(ctx, iam, bucket: str, space_name: str, label: str) -> str:
    """A role the agent may assume, reading the scope document and writing its own logs."""
    name = ctx.unique_name(f"sim2real-behav-tmrole-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "securityagent.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allowed = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{_SCOPE}"},
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/securityagent/{space_name}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="agent-scope", PolicyDocument=json.dumps(allowed))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent-scope"), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateThreatModel refuses a service role the agent space does not list in its IAM roles,
    accepts the same request once UpdateAgentSpace lists the role, and refuses it again once the
    role is dropped from the list, while the model already made with it is kept."""
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-tmrole-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_SCOPE, Body=_SCOPE_BODY)
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=_SCOPE))

    space_name = ctx.unique_name("sim2real-behav-tmrole-space-")
    listed_role = _agent_role(ctx, iam, bucket, space_name, "in")
    other_role = _agent_role(ctx, iam, bucket, space_name, "out")
    bucket_arn = f"arn:aws:s3:::{bucket}"

    space_id = sa.create_agent_space(
        name=space_name,
        awsResources={"iamRoles": [listed_role], "s3Buckets": [bucket_arn]},
        tags={"sim2real": CHECK},
    )["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))
    assert _SPACE_ID.match(space_id), f"CreateAgentSpace returned id {space_id!r}"

    made: list = []

    def keep(model_id: str) -> None:
        made.append(model_id)
        ctx.on_cleanup(lambda: _remove_models(sa, space_id, [model_id]))

    def create(title: str, role: str) -> dict:
        """CreateThreatModel, retried only while a new role cannot yet be assumed."""
        for attempt in range(10):
            try:
                out = sa.create_threat_model(
                    agentSpaceId=space_id, title=title, serviceRole=role, scopeDocs=[{"s3Location": f"s3://{bucket}/{_SCOPE}"}]
                )
            except ClientError as exc:
                if "sts:AssumeRole" not in exc.response["Error"]["Message"] or attempt == 9:
                    raise
                time.sleep(min(2**attempt, 16))
                continue
            keep(out["threatModelId"])
            assert _MODEL_ID.match(out["threatModelId"]), f"CreateThreatModel returned id {out['threatModelId']!r}"
            return out
        raise AssertionError("unreachable")

    def refused(title: str, role: str) -> tuple:
        try:
            out = sa.create_threat_model(
                agentSpaceId=space_id, title=title, serviceRole=role, scopeDocs=[{"s3Location": f"s3://{bucket}/{_SCOPE}"}]
            )
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        keep(out["threatModelId"])
        raise AssertionError(f"CreateThreatModel accepted a role the agent space does not list: {out!r}")

    def assert_unlisted(got: tuple, when: str) -> None:
        """The refusal is a ValidationException naming the role, graded by its message template."""
        code, message = got
        assert code == "ValidationException", f"{when} was answered {code!r}"
        shown = message.replace(other_role, "<role>")
        assert message.startswith("Service role '") and message.endswith("' not found in agent instance IAM roles"), (
            f"{when} was answered with message {shown!r}"
        )
        assert other_role in message, f"{when} was refused without naming the role: {shown!r}"

    first = create("warehouse-api", listed_role)
    assert first.get("serviceRole") == listed_role, f"the listed role's model echoed role {first.get('serviceRole')!r}"

    got = refused("warehouse-api-other", other_role)
    assert_unlisted(got, "an unlisted service role")

    widened = sa.update_agent_space(
        agentSpaceId=space_id, name=space_name, awsResources={"iamRoles": [listed_role, other_role], "s3Buckets": [bucket_arn]}
    )
    roles = sorted(widened.get("awsResources", {}).get("iamRoles", []))
    assert roles == sorted([listed_role, other_role]), f"UpdateAgentSpace echoed {len(roles)} IAM roles"

    second = create("warehouse-api-other", other_role)
    assert second.get("serviceRole") == other_role, f"the newly listed role's model echoed {second.get('serviceRole')!r}"

    narrowed = sa.update_agent_space(
        agentSpaceId=space_id, name=space_name, awsResources={"iamRoles": [listed_role], "s3Buckets": [bucket_arn]}
    )
    roles = narrowed.get("awsResources", {}).get("iamRoles", [])
    assert roles == [listed_role], f"UpdateAgentSpace echoed {len(roles)} IAM roles after dropping one"

    again = refused("warehouse-api-third", other_role)
    assert_unlisted(again, "a role dropped from the agent space")

    kept = sa.batch_get_threat_models(agentSpaceId=space_id, threatModelIds=list(made))
    assert kept.get("notFound", []) == [], f"BatchGetThreatModels reported {len(kept.get('notFound', []))} missing"
    by_title = {m.get("title"): m.get("serviceRole") for m in kept["threatModels"]}
    assert by_title == {"warehouse-api": listed_role, "warehouse-api-other": other_role}, (
        f"BatchGetThreatModels returned titles {sorted(by_title)!r} with roles matching: "
        f"{[by_title.get('warehouse-api') == listed_role, by_title.get('warehouse-api-other') == other_role]!r}"
    )

    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        listed, token = set(), None
        while True:
            page = sa.list_threat_models(agentSpaceId=space_id, **({"nextToken": token} if token else {}))
            listed.update(s["threatModelId"] for s in page["threatModelSummaries"])
            token = page.get("nextToken")
            if not token:
                break
        if listed == set(made) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == set(made), f"ListThreatModels listed {len(listed)} models, expected the {len(made)} accepted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
