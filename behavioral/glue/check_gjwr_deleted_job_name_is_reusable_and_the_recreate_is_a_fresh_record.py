"""gjwr-deleted-job-name-is-reusable-and-the-recreate-is-a-fresh-record."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-deleted-job-name-is-reusable-and-the-recreate-is-a-fresh-record"
GROUP = "job-config"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After DeleteJob, GetJob is EntityNotFoundException and the same CreateJob succeeds again as a
    fresh job that carries none of the deleted job's UpdateJob changes.

    A redeploy after a teardown replays the original create, so the name must be free and nothing stale may return.
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-gjwr-reuse-")
    role = _role(ctx, name)
    spec = {"Name": name, "Role": role, "GlueVersion": "4.0", "MaxRetries": 0, "Timeout": 60,
            "Command": {"Name": "glueetl", "PythonVersion": "3",
                        "ScriptLocation": f"s3://{name}-assets/scripts/job.py"},
            "Tags": {"sim2real": CHECK}}
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name)))
    assert glue.create_job(**spec)["Name"] == name, "CreateJob did not return the job name"

    glue.update_job(JobName=name, JobUpdate={
        "Role": role, "Command": spec["Command"], "GlueVersion": "4.0",
        "Description": "updated before delete", "Timeout": 30})
    updated = glue.get_job(JobName=name)["Job"]
    assert (updated.get("Description"), updated.get("Timeout")) == ("updated before delete", 30), (
        f"UpdateJob did not land: {(updated.get('Description'), updated.get('Timeout'))!r}"
    )

    assert glue.delete_job(JobName=name)["JobName"] == name, "DeleteJob did not return the job name"
    got = _error(lambda: glue.get_job(JobName=name))
    assert got == ("EntityNotFoundException", "Job not found."), f"GetJob after delete returned {got!r}"
    mutated = _error(lambda: glue.update_job(JobName=name, JobUpdate={
        "Role": role, "Command": spec["Command"]}))
    assert mutated == ("EntityNotFoundException", "Job not found."), (
        f"UpdateJob on the deleted job returned {mutated!r}"
    )

    assert glue.create_job(**spec)["Name"] == name, "the CreateJob replay after delete did not succeed"
    fresh = glue.get_job(JobName=name)["Job"]
    assert "Description" not in fresh, (
        f"the re-created job carries the deleted job's description {fresh.get('Description')!r}"
    )
    assert (fresh["Timeout"], fresh["Command"]["ScriptLocation"]) == (
        60, spec["Command"]["ScriptLocation"]), (
        f"the re-created job is {(fresh['Timeout'], fresh['Command']['ScriptLocation'])!r}, "
        f"created as {(60, spec['Command']['ScriptLocation'])!r}"
    )
    listed = [n for n in _job_names(glue) if n == name]
    assert listed == [name], f"ListJobs reports the name {len(listed)} times after the re-create"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS refuses it")


def _role(ctx, job: str) -> str:
    """A Glue-trusted role of the check's own for the job to name."""
    iam = ctx.client("iam")
    name = (job + "-role")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _job_names(glue) -> list[str]:
    """Every job name ListJobs returns, following NextToken."""
    names: list[str] = []
    kwargs: dict = {}
    while True:
        resp = glue.list_jobs(**kwargs)
        names.extend(resp.get("JobNames") or [])
        if not resp.get("NextToken"):
            return names
        kwargs["NextToken"] = resp["NextToken"]


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
