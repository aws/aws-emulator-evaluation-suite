"""create-dataset-second-train-dataset-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-second-train-dataset-rejected"
GROUP = "dataset"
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


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 90.0))


def _dataset_settles(ctx, rek, arn: str, done: str) -> dict:
    """Poll DescribeDataset until ``done``; a *_FAILED status or the deadline raises."""
    end = _deadline(ctx, 600.0)
    while True:
        desc = rek.describe_dataset(DatasetArn=arn)["DatasetDescription"]
        if desc["Status"] == done:
            return desc
        if desc["Status"].endswith("_FAILED"):
            raise AssertionError(f"dataset reached {desc['Status']!r}: {desc.get('StatusMessage')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"dataset still {desc['Status']!r}, never reached {done!r}")
        time.sleep(2)


def _drop_dataset(rek, arn: str) -> None:
    """Delete a dataset and wait until DescribeDataset no longer finds it."""
    rek.delete_dataset(DatasetArn=arn)
    for _ in range(60):
        try:
            rek.describe_dataset(DatasetArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("dataset still described two minutes after DeleteDataset")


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


def _project_datasets(ctx, rek, name: str, want: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The project's (type, ARN) datasets, polled until they equal ``want`` or the deadline passes."""
    end = _deadline(ctx, 120.0)
    while True:
        found = rek.describe_projects(ProjectNames=[name])["ProjectDescriptions"]
        assert len(found) == 1, f"DescribeProjects by name returned {len(found)} projects"
        got = sorted((d["DatasetType"], d["DatasetArn"]) for d in found[0].get("Datasets", []))
        if got == want or time.monotonic() > end:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A project holds one TRAIN dataset: a second CreateDataset of type TRAIN is refused with
    ResourceAlreadyExistsException and adds nothing, while the TEST dataset beside it is created.
    """
    rek = ctx.client("rekognition")

    project = ctx.unique_name("sim2real-rekds-")
    project_arn = rek.create_project(ProjectName=project, Tags={"sim2real": CHECK})["ProjectArn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn, n=project: _drop_project(rek, a, n),
                             "ResourceNotFoundException"))

    train_arn = rek.create_dataset(ProjectArn=project_arn, DatasetType="TRAIN",
                                   Tags={"sim2real": CHECK})["DatasetArn"]
    ctx.on_cleanup(_teardown(lambda a=train_arn: _drop_dataset(rek, a), "ResourceNotFoundException"))
    _dataset_settles(ctx, rek, train_arn, "CREATE_COMPLETE")

    code, message = _refusal(lambda: rek.create_dataset(
        ProjectArn=project_arn, DatasetType="TRAIN", Tags={"sim2real": CHECK}))
    assert (code, message) == (
        "ResourceAlreadyExistsException",
        f"The dataset can't be created. The train dataset for project {project_arn} already exists. "
        "Delete the train dataset and try again.",
    ), (
        f"a second TRAIN dataset was refused with {(code, message)!r}"
    )

    listed = _project_datasets(ctx, rek, project, [("TRAIN", train_arn)])
    assert listed == [("TRAIN", train_arn)], f"after the refusal the project lists datasets {listed!r}"

    test_arn = rek.create_dataset(ProjectArn=project_arn, DatasetType="TEST",
                                  Tags={"sim2real": CHECK})["DatasetArn"]
    ctx.on_cleanup(_teardown(lambda a=test_arn: _drop_dataset(rek, a), "ResourceNotFoundException"))
    _dataset_settles(ctx, rek, test_arn, "CREATE_COMPLETE")
    both = sorted([("TEST", test_arn), ("TRAIN", train_arn)])
    listed = _project_datasets(ctx, rek, project, both)
    assert listed == both, (
        f"after the TEST create the project lists datasets {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
