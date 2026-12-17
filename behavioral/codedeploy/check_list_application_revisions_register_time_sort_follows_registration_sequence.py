"""list-application-revisions-register-time-sort-follows-registration-sequence."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-application-revisions-register-time-sort-follows-registration-sequence"
GROUP = "ordering"
SERVICES = ["codedeploy"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_ALIASES = ("north", "east", "south", "west")
# Gap between registrations, so second-resolution registerTimes still differ.
_SPACING_S = 1.5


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


def _spec(alias: str) -> str:
    """Lambda AppSpec text that differs per alias, so each revision has its own digest."""
    return (
        "version: 0.0\n"
        "Resources:\n"
        "  - shifted:\n"
        "      Type: AWS::Lambda::Function\n"
        "      Properties:\n"
        "        Name: sim2real-order-target\n"
        f"        Alias: {alias}\n"
        "        CurrentVersion: '3'\n"
        "        TargetVersion: '4'\n"
    )


def _walk(cd, app: str, **sort) -> list[str]:
    """Every listed digest in listing order, following nextToken to the end."""
    digests: list[str] = []
    token = None
    for _ in range(50):
        params = {"applicationName": app, **sort}
        if token:
            params["nextToken"] = token
        resp = cd.list_application_revisions(**params)
        digests.extend(rev["appSpecContent"]["sha256"] for rev in resp["revisions"])
        token = resp.get("nextToken")
        if not token:
            return digests
    raise AssertionError("ListApplicationRevisions kept returning nextToken after 50 calls")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListApplicationRevisions sorted by registerTime lists revisions in the order they were
    registered when ascending and in the reverse order when descending, each exactly once.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_ListApplicationRevisions.html
    """
    cd = ctx.client("codedeploy")
    app = ctx.unique_name("sim2real-cdorder-")
    cd.create_application(applicationName=app, computePlatform="Lambda", tags=[_TAG])
    ctx.on_cleanup(
        _teardown(lambda: cd.delete_application(applicationName=app),
                  "ApplicationDoesNotExistException")
    )

    registered: list[dict] = []
    for n, alias in enumerate(_ALIASES):
        if n:
            time.sleep(_SPACING_S)
        content = _spec(alias)
        revision = {
            "revisionType": "AppSpecContent",
            "appSpecContent": {"content": content,
                               "sha256": hashlib.sha256(content.encode()).hexdigest()},
        }
        cd.register_application_revision(
            applicationName=app, revision=revision, description=f"alias {alias}"
        )
        registered.append(revision)
    own = [r["appSpecContent"]["sha256"] for r in registered]

    infos = cd.batch_get_application_revisions(applicationName=app, revisions=registered)
    assert not infos.get("errorMessage"), (
        f"BatchGetApplicationRevisions could not read every registered revision: "
        f"{infos.get('errorMessage')!r}"
    )
    times = {
        i["revisionLocation"]["appSpecContent"]["sha256"]: i["genericRevisionInfo"]["registerTime"]
        for i in infos["revisions"]
    }
    assert sorted(times) == sorted(own), (
        f"BatchGetApplicationRevisions returned {len(times)} distinct digests for "
        f"{len(own)} registered revisions"
    )
    in_registration_order = [times[d] for d in own]
    assert len(set(in_registration_order)) == len(own), (
        "revisions registered seconds apart share a registerTime: "
        f"{[t.isoformat() for t in in_registration_order]!r}"
    )
    assert in_registration_order == sorted(in_registration_order), (
        "registerTime does not follow the order the revisions were registered in: "
        f"{[t.isoformat() for t in in_registration_order]!r}"
    )

    # The listing may trail the registrations; wait until it holds all of them.
    deadline = time.monotonic() + 60
    while True:
        unsorted = _walk(cd, app)
        if sorted(unsorted) == sorted(own):
            break
        assert time.monotonic() < deadline, (
            f"after 60 s the unsorted listing holds {len(unsorted)} digests, "
            f"{len(set(unsorted) & set(own))} of the {len(own)} registered"
        )
        time.sleep(2)

    position = {d: own.index(d) for d in own}
    ascending = _walk(cd, app, sortBy="registerTime", sortOrder="ascending")
    assert ascending == own, (
        "the ascending registerTime listing gives the revisions in registration positions "
        f"{[position.get(d) for d in ascending]!r}, expected [0, 1, 2, 3]"
    )
    descending = _walk(cd, app, sortBy="registerTime", sortOrder="descending")
    assert descending == own[::-1], (
        "the descending registerTime listing gives the revisions in registration positions "
        f"{[position.get(d) for d in descending]!r}, expected [3, 2, 1, 0]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
