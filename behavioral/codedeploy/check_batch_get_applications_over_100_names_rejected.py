"""batch-get-applications-over-100-names-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-applications-over-100-names-rejected"
GROUP = "batch-limits"
SERVICES = ["codedeploy"]

_LIMIT_MESSAGE = "BatchGet size limit is 100"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """BatchGetApplications answers a 100-name batch with only the applications that exist and
    refuses a 101-name batch with BatchLimitExceededException.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_BatchGetApplications.html
    """
    cd = ctx.client("codedeploy")
    platforms = {"Server": ctx.unique_name("sim2real-cdnames-s-"),
                 "Lambda": ctx.unique_name("sim2real-cdnames-l-")}
    for platform, name in platforms.items():
        cd.create_application(
            applicationName=name,
            computePlatform=platform,
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: cd.delete_application(applicationName=n),
                                 "ApplicationDoesNotExistException"))
    real = sorted(platforms.values())
    never_created = [ctx.unique_name(f"sim2real-cdnames-x{i}-") for i in range(99)]

    at_limit = real + never_created[:98]
    assert len(at_limit) == 100, f"the boundary batch must hold 100 names, not {len(at_limit)}"
    infos = cd.batch_get_applications(applicationNames=at_limit)["applicationsInfo"]
    by_name = {info["applicationName"]: info for info in infos}
    assert sorted(by_name) == real, (
        f"a 100-name batch must return exactly the 2 existing applications, got {sorted(by_name)!r}"
    )
    served = {by_name[name]["computePlatform"]: name for name in real}
    assert served == platforms, (
        f"each application must report the platform it was created with, got {served!r}"
    )

    over_limit = real + never_created
    assert len(over_limit) == 101, f"the refused batch must hold 101 names, not {len(over_limit)}"
    code, message = _client_error(lambda: cd.batch_get_applications(applicationNames=over_limit))
    assert (code, message) == ("BatchLimitExceededException", _LIMIT_MESSAGE), (
        f"expected BatchLimitExceededException {_LIMIT_MESSAGE!r} for 101 names, got "
        f"{(code, message)!r}"
    )

    # The same applications stay readable one at a time after the refused batch.
    for name in real:
        got = cd.get_application(applicationName=name)["application"]
        assert got["applicationName"] == name, f"GetApplication returned {got!r} for {name!r}"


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
