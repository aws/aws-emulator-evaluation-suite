"""blank-justification-refused-and-decision-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blank-justification-refused-and-decision-kept"
GROUP = "control-status"
SERVICES = ["assurance"]

_VERSION = "2.0"
_GROUP_ID = "P3"
_CONTROL_ID = "P3.2"
_REQ = "P3.2-R1"
_KEPT = "Backups are run by the hosting provider."
_REPLACED = "Backups moved to the provider's managed service."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _unless_published(asr, env_arn: str, framework: str, remove) -> None:
    """Remove a group or control of a draft framework; a published one is removed by
    DeleteFramework together with its tree."""
    fw = asr.get_framework(environmentArn=env_arn, framework=framework, frameworkVersion=_VERSION)
    if fw["framework"].get("status") != "ACTIVE":
        remove()


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _decision(asr, target: dict) -> dict:
    rows = [r for r in asr.get_control_status(**target)["requirementStatuses"]
            if r["requirementId"] == _REQ]
    assert len(rows) == 1, f"expected one status row for {_REQ!r}, got {rows!r}"
    assert "statusOverride" in rows[0], f"{_REQ!r} carries no decision: {rows[0]!r}"
    return rows[0]["statusOverride"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A NOT_APPLICABLE decision whose justification is only whitespace is refused, and the
    decision already stored keeps its justification and time until a real one replaces it.

    Reference: https://docs.aws.amazon.com/assurance/latest/APIReference/API_PutControlStatusOverride.html
    """
    asr = ctx.client("assurance")

    env_arn = asr.create_environment(
        environmentName=ctx.unique_name("sim2real-behav-asr-blank-"),
        description="Workspace for a refused decision",
        environmentScope="SINGLE_ACCOUNT",
        regions=[ctx.region],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["environmentArn"]
    ctx.on_cleanup(_teardown(lambda: asr.delete_environment(environmentArn=env_arn),
                             "ResourceNotFoundException"))
    arn_head = f"arn:aws:assurance:{ctx.region}:{ctx.account}:environment/"
    assert env_arn.startswith(arn_head) and len(env_arn) > len(arn_head), (
        f"CreateEnvironment returned {env_arn!r}, not an environment ARN of this account"
    )

    project = ctx.unique_name("sim2real-behav-asr-blank-prj-")
    asr.create_project(environmentArn=env_arn, project=project,
                       resourceFilters=[f"tag:sim2real-scope={project}"])
    ctx.on_cleanup(_teardown(lambda: asr.delete_project(environmentArn=env_arn, project=project),
                             "ResourceNotFoundException"))

    framework = ctx.unique_name("sim2real-behav-asr-blank-fw-")
    keys = {"environmentArn": env_arn, "framework": framework, "frameworkVersion": _VERSION}
    asr.create_framework(**keys, title="Data retention policy")
    ctx.on_cleanup(_teardown(lambda: asr.delete_framework(**keys), "ResourceNotFoundException"))
    asr.create_control_group(**keys, controlId=_GROUP_ID, title="Backups")
    ctx.on_cleanup(_teardown(lambda: _unless_published(
        asr, env_arn, framework,
        lambda: asr.delete_control_group(**keys, controlId=_GROUP_ID)), "ResourceNotFoundException"))
    asr.create_control(
        **keys, controlId=_CONTROL_ID, parentControlId=_GROUP_ID,
        title="Backup restore test", workflowType="document",
        requirements=[{"id": _REQ, "description": "A restore from backup is tested each quarter."}],
    )
    ctx.on_cleanup(_teardown(lambda: _unless_published(
        asr, env_arn, framework,
        lambda: asr.delete_control(**keys, controlId=_CONTROL_ID)), "ResourceNotFoundException"))
    asr.publish_framework(**keys)
    asr.enable_framework(environmentArn=env_arn, framework=framework, frameworkVersion=_VERSION,
                         project=project)
    ctx.on_cleanup(_teardown(lambda: asr.disable_framework(**keys, project=project),
                             "ResourceNotFoundException"))

    target = dict(keys, project=project, controlId=_CONTROL_ID)
    declared = asr.put_control_status_override(
        **target, requirementId=_REQ, type="NOT_APPLICABLE", justification=_KEPT)["statusOverride"]
    assert declared["justification"] == _KEPT, f"declared justification echoed {declared!r}"
    held = _decision(asr, target)

    got = _refusal(lambda: asr.put_control_status_override(
        **target, requirementId=_REQ, type="NOT_APPLICABLE", justification="   \t  "))
    assert got == ("ValidationException",
                   "A NOT_APPLICABLE override requires a justification of 1 to 1024 characters"), (
        f"a whitespace-only justification was answered {got!r}"
    )

    kept = _decision(asr, target)
    assert (kept["justification"], kept["declaredAt"]) == (held["justification"], held["declaredAt"]), (
        f"the refused request changed the stored decision from {held!r} to {kept!r}"
    )

    replaced = asr.put_control_status_override(
        **target, requirementId=_REQ, type="NOT_APPLICABLE", justification=_REPLACED)["statusOverride"]
    now = _decision(asr, target)
    assert now["justification"] == _REPLACED, f"stored justification is {now['justification']!r}"
    assert now["declaredAt"] == replaced["declaredAt"] and now["declaredAt"] > held["declaredAt"], (
        f"after the accepted redeclaration declaredAt is {now['declaredAt']!r}; held {held['declaredAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
