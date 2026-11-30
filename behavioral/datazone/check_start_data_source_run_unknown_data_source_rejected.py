"""start-data-source-run-unknown-data-source-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-data-source-run-unknown-data-source-rejected"
GROUP = "rejection"
SERVICES = ["datazone"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDataSourceRun on a data source id the domain does not hold is refused with
    ResourceNotFoundException naming that id, and GetDataSource agrees the id does not exist.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_with_project(ctx, dz)
    missing = ctx.unique_name("ds").replace("-", "")[:30]

    listed = dz.list_data_sources(domainIdentifier=domain_id, projectIdentifier=project_id)["items"]
    assert all(item["dataSourceId"] != missing for item in listed), (
        "a fresh project must not list the id the check made up"
    )

    code, message = _refusal(
        lambda: dz.start_data_source_run(domainIdentifier=domain_id, dataSourceIdentifier=missing)
    )
    assert code == "ResourceNotFoundException", f"StartDataSourceRun on an unknown data source: {code!r}"
    assert (
        message.startswith("The DataSource doesn't exist with dataSourceId=")
        and message.endswith(f"{missing}.")
    ), (
        f"the StartDataSourceRun refusal must name the unknown id, got {message!r}"
    )

    code, message = _refusal(lambda: dz.get_data_source(domainIdentifier=domain_id, identifier=missing))
    assert code == "ResourceNotFoundException", (
        f"GetDataSource on the same id must agree that it does not exist: {code!r}"
    )
    assert (
        message.startswith("The DataSource doesn't exist with dataSourceId=")
        and message.endswith(f"{missing}.")
    ), (
        f"the GetDataSource refusal must name the unknown id, got {message!r}"
    )


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settle(fn, retry_codes, attempts=10):
    """Call ``fn`` until it stops raising one of ``retry_codes`` (IAM trust propagation)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _domain_gone(dz, domain_id, budget_s=240.0):
    """Delete the domain and wait until a read no longer finds it, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = dz.get_domain(identifier=domain_id)["status"]
        except ClientError as exc:
            # a deleted domain reads as not found, or as denied once its tags are gone
            if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "AccessDeniedException"):
                return
            raise
        if status == "DELETED":
            return
        if status == "DELETION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain did not finish deleting: last status {status!r}")
        time.sleep(2)


def _domain_with_project(ctx, dz):
    """A fresh domain, AVAILABLE, with one project; every piece is torn down after use."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-dzexec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "datazone.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    domain_id = _settle(
        lambda: dz.create_domain(
            name=ctx.unique_name("sim2real-dz-"),
            description="sim2real",
            domainExecutionRole=role_arn,
            tags={"sim2real": CHECK},
        )["id"],
        ("ValidationException", "AccessDeniedException"),
    )
    ctx.on_cleanup(lambda: _domain_gone(dz, domain_id))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            break
        assert status == "CREATING" and time.monotonic() < deadline, (
            f"domain never became AVAILABLE: last status {status!r}"
        )
        time.sleep(2)
    project_id = _settle(
        lambda: dz.create_project(
            domainIdentifier=domain_id,
            name=ctx.unique_name("sim2real-dzp-"),
            resourceTags={"sim2real": CHECK},
        )["id"],
        ("AccessDeniedException", "ValidationException"),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_project(
                domainIdentifier=domain_id, identifier=project_id, skipDeletionCheck=True
            ),
            "ResourceNotFoundException",
        )
    )
    return domain_id, project_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
