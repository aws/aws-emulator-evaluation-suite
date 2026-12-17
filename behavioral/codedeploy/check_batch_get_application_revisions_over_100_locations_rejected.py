"""batch-get-application-revisions-over-100-locations-rejected."""
from __future__ import annotations

import hashlib
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-application-revisions-over-100-locations-rejected"
GROUP = "batch-limits"
SERVICES = ["codedeploy"]

_LIMIT_MESSAGE = "BatchGet size limit is 100"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """BatchGetApplicationRevisions serves 26 and 100 distinct revision locations, although its API
    reference states at most 25, counting the unregistered ones in errorMessage; it refuses 101
    distinct locations with BatchLimitExceededException and serves 101 repeats of 3.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_BatchGetApplicationRevisions.html
    """
    cd = ctx.client("codedeploy")
    app = ctx.unique_name("sim2real-cdrevlim-")
    cd.create_application(
        applicationName=app,
        computePlatform="Lambda",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))

    registered = [_appspec_location(f"registered-{i}") for i in range(3)]
    for location in registered:
        cd.register_application_revision(
            applicationName=app, revision=location, description=f"sim2real {CHECK}"
        )
    want = {loc["appSpecContent"]["sha256"] for loc in registered}

    # 26 distinct locations: one past the 25 the API reference states, still served.
    over_25 = registered + [_appspec_location(f"absent-{i}") for i in range(23)]
    got = cd.batch_get_application_revisions(applicationName=app, revisions=over_25)
    assert _hashes(got) == want, (
        f"a 26-location batch must return exactly the 3 registered revisions, got "
        f"{len(got.get('revisions', []))} entries"
    )
    assert got.get("errorMessage") == "Only 3 out of 26 application revision(s) can be retrieved.", (
        f"unexpected errorMessage for 26 locations: {got.get('errorMessage')!r}"
    )

    at_limit = registered + [_appspec_location(f"absent-{i}") for i in range(97)]
    got = cd.batch_get_application_revisions(applicationName=app, revisions=at_limit)
    assert _hashes(got) == want, (
        f"a 100-location batch must return the 3 registered revisions, got "
        f"{len(got.get('revisions', []))} entries"
    )
    assert got.get("errorMessage") == "Only 3 out of 100 application revision(s) can be retrieved.", (
        f"unexpected errorMessage for 100 locations: {got.get('errorMessage')!r}"
    )

    over_limit = registered + [_appspec_location(f"absent-{i}") for i in range(98)]
    assert len(over_limit) == 101, f"the refused batch must hold 101 locations, not {len(over_limit)}"
    code, message = _client_error(
        lambda: cd.batch_get_application_revisions(applicationName=app, revisions=over_limit)
    )
    assert (code, message) == ("BatchLimitExceededException", _LIMIT_MESSAGE), (
        f"expected BatchLimitExceededException {_LIMIT_MESSAGE!r} for 101 locations, got "
        f"{(code, message)!r}"
    )

    # The bound counts distinct locations: 101 copies of the 3 registered ones are served.
    repeated = [registered[i % 3] for i in range(101)]
    got = cd.batch_get_application_revisions(applicationName=app, revisions=repeated)
    assert _hashes(got) == want, (
        f"101 repeats of 3 registered locations must return those 3, got "
        f"{len(got.get('revisions', []))} entries"
    )
    assert got.get("errorMessage") == "", (
        f"every repeated location is registered, so errorMessage must be empty: "
        f"{got.get('errorMessage')!r}"
    )


def _appspec_location(label: str) -> dict:
    """An AppSpecContent revision location whose content is unique to ``label``."""
    body = json.dumps({
        "version": 0.0,
        "Resources": [{"target": {"Type": "AWS::Lambda::Function", "Properties": {
            "Name": f"sim2real-{label}", "Alias": "live",
            "CurrentVersion": "1", "TargetVersion": "2"}}}],
    })
    return {
        "revisionType": "AppSpecContent",
        "appSpecContent": {"content": body, "sha256": hashlib.sha256(body.encode()).hexdigest()},
    }


def _hashes(response: dict) -> set:
    return {r["revisionLocation"]["appSpecContent"]["sha256"] for r in response["revisions"]}


def _client_error(call):
    """(code, message) of the refusal; a success raises, since AWS refuses this call."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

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
