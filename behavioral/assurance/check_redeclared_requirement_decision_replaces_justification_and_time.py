"""redeclared-requirement-decision-replaces-justification-and-time."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redeclared-requirement-decision-replaces-justification-and-time"
GROUP = "control-status"
SERVICES = ["assurance"]

_VERSION = "1.0"
_GROUP_ID = "K1"
_CONTROL_ID = "K1.1"
_REQ_A = "K1.1-R1"
_REQ_B = "K1.1-R2"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_while_draft(asr, env_arn: str, framework: str, remove) -> None:
    """Delete a group or control only while its framework is a draft; publishing freezes both,
    and DeleteFramework then removes them with the framework."""
    fw = asr.get_framework(environmentArn=env_arn, framework=framework, frameworkVersion=_VERSION)
    if fw["framework"].get("status") == "ACTIVE":
        return
    remove()


def _requirement(status: dict, req_id: str) -> dict:
    found = [r for r in status["requirementStatuses"] if r["requirementId"] == req_id]
    assert len(found) == 1, (
        f"expected one status row for {req_id!r}, got {[r['requirementId'] for r in status['requirementStatuses']]!r}"
    )
    return found[0]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Declaring a requirement not applicable again replaces its justification and moves its
    declaredAt forward, while the decision on its sibling requirement keeps its own time.

    Reference: https://docs.aws.amazon.com/assurance/latest/APIReference/API_PutControlStatusOverride.html
    """
    asr = ctx.client("assurance")
    caller = ctx.client("sts").get_caller_identity()["Arn"]

    env_arn = asr.create_environment(
        environmentName=ctx.unique_name("sim2real-behav-asr-env-"),
        description="Workspace for a requirement decision round trip",
        environmentScope="SINGLE_ACCOUNT",
        regions=[ctx.region],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["environmentArn"]
    ctx.on_cleanup(_teardown(lambda: asr.delete_environment(environmentArn=env_arn),
                             "ResourceNotFoundException"))
    prefix = f"arn:aws:assurance:{ctx.region}:{ctx.account}:environment/"
    assert env_arn.startswith(prefix) and len(env_arn) > len(prefix), (
        f"environment ARN {env_arn!r} is not an assurance environment ARN of this account"
    )

    project = ctx.unique_name("sim2real-behav-asr-prj-")
    asr.create_project(environmentArn=env_arn, project=project,
                       resourceFilters=[f"tag:sim2real-scope={project}"])
    ctx.on_cleanup(_teardown(lambda: asr.delete_project(environmentArn=env_arn, project=project),
                             "ResourceNotFoundException"))

    framework = ctx.unique_name("sim2real-behav-asr-fw-")
    keys = {"environmentArn": env_arn, "framework": framework, "frameworkVersion": _VERSION}
    asr.create_framework(**keys, title="Vendor onboarding policy")
    ctx.on_cleanup(_teardown(lambda: asr.delete_framework(**keys), "ResourceNotFoundException"))

    asr.create_control_group(**keys, controlId=_GROUP_ID, title="Vendor management")
    ctx.on_cleanup(_teardown(lambda: _remove_while_draft(
        asr, env_arn, framework,
        lambda: asr.delete_control_group(**keys, controlId=_GROUP_ID)), "ResourceNotFoundException"))
    asr.create_control(
        **keys, controlId=_CONTROL_ID, parentControlId=_GROUP_ID,
        title="Vendor security questionnaire", workflowType="document",
        requirements=[
            {"id": _REQ_A, "description": "Each new vendor returns a security questionnaire."},
            {"id": _REQ_B, "description": "Questionnaires are renewed every two years."},
        ],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_while_draft(
        asr, env_arn, framework,
        lambda: asr.delete_control(**keys, controlId=_CONTROL_ID)), "ResourceNotFoundException"))

    asr.publish_framework(**keys)
    asr.enable_framework(environmentArn=env_arn, framework=framework, frameworkVersion=_VERSION,
                         project=project)
    ctx.on_cleanup(_teardown(lambda: asr.disable_framework(**keys, project=project),
                             "ResourceNotFoundException"))

    target = dict(keys, project=project, controlId=_CONTROL_ID)
    first_a = asr.put_control_status_override(
        **target, requirementId=_REQ_A, type="NOT_APPLICABLE",
        justification="Vendors are onboarded by the parent company.")["statusOverride"]
    first_b = asr.put_control_status_override(
        **target, requirementId=_REQ_B, type="NOT_APPLICABLE",
        justification="No vendor contract lasts two years.")["statusOverride"]
    assert first_b["declaredBy"] == caller, (
        f"declaredBy {first_b['declaredBy']!r} is not the calling principal {caller!r}"
    )

    before = asr.get_control_status(**target)
    stored_a = _requirement(before, _REQ_A)["statusOverride"]
    stored_b = _requirement(before, _REQ_B)["statusOverride"]
    assert stored_a["declaredAt"] == first_a["declaredAt"], (
        f"stored declaredAt {stored_a['declaredAt']!r} differs from the declared {first_a['declaredAt']!r}"
    )
    assert stored_b["declaredAt"] == first_b["declaredAt"], (
        f"stored declaredAt {stored_b['declaredAt']!r} differs from the declared {first_b['declaredAt']!r}"
    )

    again_b = asr.put_control_status_override(
        **target, requirementId=_REQ_B, type="NOT_APPLICABLE",
        justification="Contracts are renewed yearly, so renewal is covered elsewhere.")["statusOverride"]
    assert again_b["declaredAt"] > first_b["declaredAt"], (
        f"redeclaring moved declaredAt from {first_b['declaredAt']!r} to {again_b['declaredAt']!r}, not later"
    )

    after = asr.get_control_status(**target)
    now_b = _requirement(after, _REQ_B)
    now_a = _requirement(after, _REQ_A)
    assert now_b["status"] == "not_applicable", f"redeclared requirement reads {now_b['status']!r}"
    assert now_b["statusOverride"]["justification"] == (
        "Contracts are renewed yearly, so renewal is covered elsewhere."), (
        f"stored justification is {now_b['statusOverride']['justification']!r}, not the new one"
    )
    assert now_b["statusOverride"]["declaredAt"] == again_b["declaredAt"], (
        f"stored declaredAt {now_b['statusOverride']['declaredAt']!r} is not the redeclared "
        f"{again_b['declaredAt']!r}"
    )
    assert now_b["statusOverride"]["declaredBy"] == caller, (
        f"declaredBy {now_b['statusOverride']['declaredBy']!r} is not the calling principal {caller!r}"
    )
    assert now_a["statusOverride"]["justification"] == "Vendors are onboarded by the parent company.", (
        f"sibling justification changed to {now_a['statusOverride']['justification']!r}"
    )
    assert now_a["statusOverride"]["declaredAt"] == first_a["declaredAt"], (
        f"sibling declaredAt moved from {first_a['declaredAt']!r} to {now_a['statusOverride']['declaredAt']!r}"
    )
    counts = (after["applicableRequirementCount"], after["excludedRequirementCount"], after["status"])
    assert counts == (0, 2, "NOT_APPLICABLE"), (
        f"(applicable, excluded, status) with both requirements excluded is {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
