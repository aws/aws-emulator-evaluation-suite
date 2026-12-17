"""create-project-repeated-token-returns-same-project."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-project-repeated-token-returns-same-project'
GROUP = 'projects'
SERVICES = ['textract']

_ARN = re.compile(r"^arn:aws[a-z-]*:textract:[a-z0-9-]+:[0-9]{12}:project/[a-zA-Z0-9-]{12,36}$")
_EXTRACTION = {
    "BoundingBox": {"State": "ENABLED"},
    "Granularity": {"Types": ["WORD"]},
    "OutputFormat": {
        "TextFormat": {"Types": ["HTML"]},
        "AdditionalFileFormat": {"State": "DISABLED"},
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _named(tx, name: str) -> list:
    """The ARNs of every listed project called ``name``."""
    arns, token = [], None
    for _ in range(100):
        page = tx.list_projects(**({"NextToken": token} if token else {}))
        arns += [p["ProjectArn"] for p in page["Projects"] if p.get("ProjectName") == name]
        token = page.get("NextToken")
        if not token:
            return arns
    raise AssertionError("ListProjects still returned a NextToken after 100 pages")


def _poll(ctx, read, done, what: str):
    """``read()`` until ``done(value)``, within the time the run has left."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateProject with the same client token and request returns the first project's
    ARN, while the same request under a new client token is refused with ConflictException; no
    second project exists under the name and the stored configuration is the one requested.

    Reference: https://docs.aws.amazon.com/textract/latest/APIReference/API_CreateProject.html
    """
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-behav-proj-tok-")
    request = {
        "ProjectName": name,
        "ClientRequestToken": str(uuid.uuid4()),
        "ExtractionConfiguration": _EXTRACTION,
        "Tags": {"sim2real": CHECK},
    }

    first = tx.create_project(**request)
    arn = first["ProjectArn"]
    ctx.on_cleanup(
        _teardown(lambda: tx.delete_project(ProjectArn=arn), "ResourceNotFoundException")
    )
    assert _ARN.match(arn), f"CreateProject returned a ProjectArn of unexpected shape: {arn!r}"

    again = tx.create_project(**request)
    if again["ProjectArn"] != arn:
        other = again["ProjectArn"]
        ctx.on_cleanup(
            _teardown(lambda: tx.delete_project(ProjectArn=other), "ResourceNotFoundException")
        )
        raise AssertionError(f"the repeated token created another project: {again!r}")
    assert again.get("Status") == "COMPLETED", f"the repeated create answered status {again!r}"

    fresh_token = {**request, "ClientRequestToken": str(uuid.uuid4())}
    try:
        stray = tx.create_project(**fresh_token)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        other = stray["ProjectArn"]
        ctx.on_cleanup(
            _teardown(lambda: tx.delete_project(ProjectArn=other), "ResourceNotFoundException")
        )
        raise AssertionError(f"the same name under a new client token was accepted: {stray!r}")
    expected = ("ConflictException", "A project with the same name already exists.")
    assert refusal == expected, f"the same name under a new client token was refused with {refusal!r}"

    holders = _poll(ctx, lambda: _named(tx, name), lambda arns: arn in arns,
                    "the project listed under its name")
    assert holders == [arn], f"the listing holds {len(holders)} projects named {name!r}"

    stored = tx.get_project(ProjectArn=arn)
    assert stored["ExtractionConfiguration"] == _EXTRACTION, (
        f"the stored extraction configuration is {stored.get('ExtractionConfiguration')!r}"
    )
    assert (stored["ProjectName"], stored["Status"]) == (name, "COMPLETED"), (
        f"the project reads back as {stored.get('ProjectName')!r} {stored.get('Status')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
