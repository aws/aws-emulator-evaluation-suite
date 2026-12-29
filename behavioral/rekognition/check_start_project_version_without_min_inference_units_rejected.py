"""start-project-version-without-min-inference-units-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-project-version-without-min-inference-units-rejected"
GROUP = "models"
SERVICES = ["rekognition"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_project(rek, arn: str, name: str) -> None:
    rek.delete_project(ProjectArn=arn)
    deadline = time.monotonic() + 20
    while rek.describe_projects(ProjectNames=[name])["ProjectDescriptions"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"project {name!r} still listed 20s after DeleteProject")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartProjectVersion refuses a request with no MinInferenceUnits before it looks the model up,
    while the same request carrying MinInferenceUnits=1 reaches the lookup and finds no model.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_StartProjectVersion.html
    """
    rek = ctx.client("rekognition")
    unvalidated = ctx.client("rekognition", config=Config(parameter_validation=False))
    project = ctx.unique_name("sim2real-rekiu-")

    project_arn = rek.create_project(ProjectName=project, Tags={"sim2real": project})["ProjectArn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn, n=project: _delete_project(rek, a, n),
                             "ResourceNotFoundException"))

    base, stamp = project_arn.rsplit("/", 1)
    assert stamp.isdigit() and base.endswith(f":project/{project}"), (
        f"CreateProject returned an ARN of unexpected shape for {project!r}"
    )
    version_arn = f"{base}/version/{ctx.unique_name('never-trained-')}/{stamp}"

    control = _refusal(lambda: rek.start_project_version(
        ProjectVersionArn=version_arn, MinInferenceUnits=1))
    assert control == (
        "ResourceNotFoundException", f"ProjectVersion {version_arn} does not exist"
    ), (
        f"MinInferenceUnits=1 on a version the project never trained gave {control!r}"
    )

    refused = _refusal(lambda: unvalidated.start_project_version(ProjectVersionArn=version_arn))
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value null at 'minInferenceUnits' failed to satisfy "
        "constraint: Member must not be null",
    ), f"StartProjectVersion without MinInferenceUnits gave {refused!r}"

    versions = rek.describe_project_versions(ProjectArn=project_arn)["ProjectVersionDescriptions"]
    assert versions == [], f"the project lists model versions after the refusals: {versions!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
