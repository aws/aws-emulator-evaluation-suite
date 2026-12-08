"""stage-condition-rule-missing-required-property-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-condition-rule-missing-required-property-rejected"
GROUP = "conditions"
SERVICES = ["codepipeline"]

_RULE_PROVIDER = "VariableCheck"
_SOURCE_KEY = "input/source.zip"
_ARN_ROLE = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/.+$")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {got!r}")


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
    name = ctx.unique_name("sim2real-cpreq-").lower()[:63]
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
    name = ctx.unique_name("sim2real-cpreq-role-")[:64]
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


def _gate_rule(declaration: dict) -> dict:
    return declaration["stages"][1]["beforeEntry"]["conditions"][0]["rules"][0]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stage-condition rule that omits a configuration property ListRuleTypes marks required is
    refused and leaves the stored pipeline as it was; restoring the property is accepted.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ListRuleTypes.html
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/stage-conditions.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    listed = [r for r in cp.list_rule_types(ruleOwnerFilter="AWS")["ruleTypes"]
              if r["id"]["provider"] == _RULE_PROVIDER]
    assert len(listed) == 1, f"expected one listed {_RULE_PROVIDER} rule type, got {len(listed)}"
    rule_id = listed[0]["id"]
    props = {p["name"]: p["required"] for p in listed[0]["ruleConfigurationProperties"]}
    assert props.get("Value") is True and props.get("Variable") is True, (
        f"{_RULE_PROVIDER} property requirements were {props!r}; expected Variable and Value required"
    )

    bucket = _bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cpreq-pl-")[:100]
    whole = {"Variable": "#{Src.VersionId}", "Value": "unset", "Operator": "NE"}
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {
                "name": "Origin",
                "actions": [{
                    "name": "Pull",
                    "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                    "configuration": {
                        "S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY, "PollForSourceChanges": "false",
                    },
                    "outputArtifacts": [{"name": "Pulled"}],
                    "namespace": "Src",
                }],
            },
            {
                "name": "Gate",
                "actions": [{
                    "name": "Approve",
                    "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"},
                }],
                "beforeEntry": {"conditions": [{
                    "result": "FAIL",
                    "rules": [{"name": "HasVersion", "ruleTypeId": dict(rule_id),
                               "configuration": dict(whole)}],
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
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            not_assumable = err["Code"] == "InvalidStructureException" and "role" in err.get("Message", "").lower()
            if not not_assumable or attempt >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * attempt, 8.0))
    ctx.on_cleanup(lambda: _stop_and_delete(cp, name, max(30.0, min(90.0, (ctx.time_left() or 90.0) - 10.0))))

    stored = cp.get_pipeline(name=name)["pipeline"]
    assert (stored["version"], _gate_rule(stored)["configuration"]) == (1, whole), (
        f"control pipeline read back as version {stored['version']!r} with {_gate_rule(stored)!r}"
    )

    broken = json.loads(json.dumps(stored))
    del _gate_rule(broken)["configuration"]["Value"]
    code, message = _refusal(lambda: cp.update_pipeline(pipeline=broken))
    missing = (
        "InvalidActionDeclarationException",
        "Action configuration for action 'HasVersion' is missing required configuration 'Value'",
    )
    assert (code, message) == missing, (
        f"UpdatePipeline without the required Value gave {(code, message)!r}"
    )

    after = cp.get_pipeline(name=name)["pipeline"]
    assert (after["version"], _gate_rule(after)["configuration"]) == (1, whole), (
        f"a refused update left version {after['version']!r} with {_gate_rule(after)['configuration']!r}"
    )

    restored = json.loads(json.dumps(broken))
    _gate_rule(restored)["configuration"]["Value"] = "unknown"
    accepted = cp.update_pipeline(pipeline=restored)["pipeline"]
    assert accepted["version"] == 2, f"the restored update reported version {accepted['version']!r}"
    final = cp.get_pipeline(name=name)["pipeline"]
    assert _gate_rule(final)["configuration"].get("Value") == "unknown", (
        f"after the restored update the rule reads {_gate_rule(final)['configuration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
