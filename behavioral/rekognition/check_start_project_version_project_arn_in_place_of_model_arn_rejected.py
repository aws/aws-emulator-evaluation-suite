"""start-project-version-project-arn-in-place-of-model-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-project-version-project-arn-in-place-of-model-arn-rejected"
GROUP = "model"
SERVICES = ["rekognition"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_project(rek, arn: str, name: str) -> None:
    """Delete a project and wait until DescribeProjects no longer lists it."""
    rek.delete_project(ProjectArn=arn)
    for _ in range(60):
        if not rek.describe_projects(ProjectNames=[name])["ProjectDescriptions"]:
            return
        time.sleep(2)
    raise AssertionError("project still listed two minutes after DeleteProject")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


_MODEL_ARN_PATTERN = (
    r"(^arn:[a-z\d-]+:rekognition:[a-z\d-]+:\d{12}:project\/[a-zA-Z0-9_.\-]{1,255}"
    r"\/version\/[a-zA-Z0-9_.\-]{1,255}\/[0-9]+$)"
)


def _versions(rek, project_arn: str) -> list[str]:
    out, token = [], None
    while True:
        page = rek.describe_project_versions(ProjectArn=project_arn, **({"NextToken": token} if token else {}))
        out.extend(v["ProjectVersionArn"] for v in page["ProjectVersionDescriptions"])
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartProjectVersion takes a model ARN in ProjectVersionArn: the project's own ARN there fails the
    model-ARN pattern with ValidationException, and a well-formed model ARN the project lacks is not found.
    """
    rek = ctx.client("rekognition")

    project = ctx.unique_name("sim2real-rekpv-")
    project_arn = rek.create_project(ProjectName=project, Tags={"sim2real": CHECK})["ProjectArn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn, n=project: _drop_project(rek, a, n),
                             "ResourceNotFoundException"))
    assert _versions(rek, project_arn) == [], "a new project already lists model versions"

    code, message = _refusal(lambda: rek.start_project_version(
        ProjectVersionArn=project_arn, MinInferenceUnits=1))
    assert (code, message) == ("ValidationException", (
        f"1 validation error detected: Value '{project_arn}' at 'projectVersionArn' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_MODEL_ARN_PATTERN}"
    )), (
        f"a project ARN as ProjectVersionArn was refused with {(code, message)!r}"
    )

    base = project_arn.rsplit("/", 1)[0]
    absent = f"{base}/version/{project}.never-trained/{project_arn.rsplit('/', 1)[1]}"
    code, message = _refusal(lambda: rek.start_project_version(
        ProjectVersionArn=absent, MinInferenceUnits=1))
    assert (code, message) == ("ResourceNotFoundException", f"ProjectVersion {absent} does not exist"), (
        f"a model ARN the project lacks was refused with {(code, message)!r}"
    )

    assert _versions(rek, project_arn) == [], "the refused starts left a model version in the project"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
