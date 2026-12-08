"""listed-rule-type-is-accepted-in-a-stage-condition."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listed-rule-type-is-accepted-in-a-stage-condition"
GROUP = "conditions"
SERVICES = ["codepipeline"]

_RULE_PROVIDER = "VariableCheck"
_SOURCE_KEY = "input/source.zip"
_ARN_ROLE = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/.+$")
_ARN_PIPELINE = re.compile(r"^arn:aws[a-z-]*:codepipeline:[a-z0-9-]+:\d{12}:.+$")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {got!r}")


def _all_rule_types(cp, **filters) -> list[dict]:
    """ListRuleTypes is unpaginated: one answer holds every rule type the filters admit."""
    return list(cp.list_rule_types(**filters)["ruleTypes"])


def _ignore(undo, *gone: str):
    """A cleanup that treats only the resource's own not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-cprule-").lower()[:63]
    args: dict = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_delete() -> None:
        try:
            pages = s3.get_paginator("list_object_versions").paginate(Bucket=name)
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for page in pages
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchBucket":
                return
            raise
        if doomed:
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": doomed}).get("Errors", [])
            if errors:
                raise AssertionError(f"{len(errors)} object version(s) were not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "stage condition source revision\n")
    s3.put_object(Bucket=name, Key=_SOURCE_KEY, Body=buf.getvalue())
    return name


def _service_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-cprule-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codepipeline.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        _ignore(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket"), "NoSuchEntity")()
        _ignore(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    assert _ARN_ROLE.match(arn), f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                "s3:GetBucketVersioning", "s3:ListBucket",
            ],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket", PolicyDocument=json.dumps(access))
    return arn


def _stop_and_delete(cp, name: str, budget_s: float) -> None:
    """Stop every in-progress execution, delete the pipeline, and wait until it reads gone."""
    try:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for run in runs:
        if run["status"] == "InProgress":
            _ignore(
                lambda rid=run["pipelineExecutionId"]: cp.stop_pipeline_execution(
                    pipelineName=name, pipelineExecutionId=rid, abandon=True,
                    reason="teardown",
                ),
                "PipelineExecutionNotFoundException",
            )()
    cp.delete_pipeline(name=name)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cp.get_pipeline(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "PipelineNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline still readable {budget_s:.0f}s after DeletePipeline")
        time.sleep(2)


def _hold_rule(declaration: dict) -> dict:
    return declaration["stages"][1]["onSuccess"]["conditions"][0]["rules"][0]


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule type ListRuleTypes lists is accepted in a stage condition and read back as declared,
    while a rule provider the listing does not name is refused and leaves the pipeline unchanged.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ListRuleTypes.html
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/stage-conditions.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    owned = _all_rule_types(cp, ruleOwnerFilter="AWS")
    providers = sorted(r["id"]["provider"] for r in owned)
    assert owned, "ListRuleTypes with ruleOwnerFilter AWS returned no rule types"
    off_owner = [r["id"] for r in owned if r["id"].get("owner") != "AWS" or r["id"]["category"] != "Rule"]
    assert off_owner == [], f"rule types outside owner AWS / category Rule were listed: {off_owner!r}"
    picked = [r for r in owned if r["id"]["provider"] == _RULE_PROVIDER]
    assert len(picked) == 1, f"expected one {_RULE_PROVIDER} rule type, listed providers: {providers!r}"
    rule_type = picked[0]
    rule_id = rule_type["id"]
    required = sorted(p["name"] for p in rule_type["ruleConfigurationProperties"] if p["required"])
    assert required == ["Value", "Variable"], (
        f"{_RULE_PROVIDER} lists required properties {required!r}, expected ['Value', 'Variable']"
    )
    arts = rule_type["inputArtifactDetails"]
    assert (arts["minimumCount"], arts["maximumCount"]) == (0, 0), (
        f"{_RULE_PROVIDER} input artifact counts were {arts!r}, expected minimum 0 and maximum 0"
    )
    regional = _all_rule_types(cp, regionFilter=ctx.region)
    assert rule_id in [r["id"] for r in regional], (
        f"ListRuleTypes regionFilter={ctx.region!r} omits {rule_id!r}; it lists "
        f"{sorted(r['id']['provider'] for r in regional)!r}"
    )

    bucket = _bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cprule-pl-")[:100]
    rule_config = {"Variable": "#{SourceVariables.VersionId}", "Operator": "NE", "Value": "none"}
    assert sorted(set(required) - set(rule_config)) == [], f"rule config misses {required!r}"
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {
                "name": "Source",
                "actions": [{
                    "name": "Fetch",
                    "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                    "configuration": {
                        "S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY, "PollForSourceChanges": "false",
                    },
                    "outputArtifacts": [{"name": "Fetched"}],
                    "namespace": "SourceVariables",
                }],
            },
            {
                "name": "Hold",
                "actions": [{
                    "name": "Signoff",
                    "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"},
                }],
                "onSuccess": {"conditions": [{
                    "result": "FAIL",
                    "rules": [{"name": "VersionPresent", "ruleTypeId": dict(rule_id),
                               "configuration": dict(rule_config)}],
                }]},
            },
        ],
    }

    # A role created moments ago may not be assumable yet: retry only that refusal, bounded.
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left or 90.0) - 60.0))
    attempt = 0
    while True:
        attempt += 1
        try:
            created = cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            not_assumable = err["Code"] == "InvalidStructureException" and "role" in err.get("Message", "").lower()
            if not not_assumable or attempt >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * attempt, 8.0))
    ctx.on_cleanup(lambda: _stop_and_delete(cp, name, max(30.0, min(90.0, (ctx.time_left() or 90.0) - 10.0))))

    created_rule = _hold_rule(created["pipeline"])
    assert created_rule["ruleTypeId"] == rule_id, (
        f"CreatePipeline echoed ruleTypeId {created_rule['ruleTypeId']!r}, expected {rule_id!r}"
    )
    stored = cp.get_pipeline(name=name)
    assert _ARN_PIPELINE.match(stored["metadata"]["pipelineArn"]), (
        f"GetPipeline returned an ARN of unexpected shape: {stored['metadata']['pipelineArn']!r}"
    )
    assert stored["pipeline"]["version"] == 1, f"new pipeline is at version {stored['pipeline']['version']!r}"
    read_rule = _hold_rule(stored["pipeline"])
    assert read_rule["ruleTypeId"] == rule_id, (
        f"GetPipeline holds ruleTypeId {read_rule['ruleTypeId']!r}, expected the listed {rule_id!r}"
    )
    assert read_rule["configuration"] == rule_config, (
        f"GetPipeline holds rule configuration {read_rule['configuration']!r}, expected {rule_config!r}"
    )
    assert stored["pipeline"]["stages"][1]["onSuccess"]["conditions"][0]["result"] == "FAIL", (
        f"condition result read back as {stored['pipeline']['stages'][1]['onSuccess']!r}"
    )

    unlisted = f"{_RULE_PROVIDER}Absent"
    assert unlisted not in providers, f"{unlisted!r} is a listed provider: {providers!r}"
    changed = json.loads(json.dumps(stored["pipeline"]))
    _hold_rule(changed)["ruleTypeId"]["provider"] = unlisted
    code, message = _refusal(lambda: cp.update_pipeline(pipeline=changed))
    region_token = ctx.region.upper().replace("-", "_")
    expected = (
        "InvalidActionDeclarationException",
        f"ActionType (Category: 'Rule', Provider: '{unlisted}', Owner: 'AWS', Version: "
        f"'{rule_id['version']}') in action 'VersionPresent' is not available in region '{region_token}'",
    )
    assert (code, message) == expected, (
        f"UpdatePipeline with unlisted rule provider gave {(code, message)!r}"
    )

    after = cp.get_pipeline(name=name)["pipeline"]
    assert after["version"] == 1, f"a refused update moved the pipeline to version {after['version']!r}"
    assert _hold_rule(after)["ruleTypeId"] == rule_id, (
        f"a refused update changed the stored ruleTypeId to {_hold_rule(after)['ruleTypeId']!r}"
    )

    kept = json.loads(json.dumps(stored["pipeline"]))
    _hold_rule(kept)["configuration"]["Value"] = "absent"
    updated = cp.update_pipeline(pipeline=kept)["pipeline"]
    assert updated["version"] == 2, f"an accepted update reported version {updated['version']!r}, expected 2"
    final = cp.get_pipeline(name=name)["pipeline"]
    assert (final["version"], _hold_rule(final)["ruleTypeId"], _hold_rule(final)["configuration"]["Value"]) == (
        2, rule_id, "absent"
    ), f"after the accepted update GetPipeline read {final['version']!r}, {_hold_rule(final)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
