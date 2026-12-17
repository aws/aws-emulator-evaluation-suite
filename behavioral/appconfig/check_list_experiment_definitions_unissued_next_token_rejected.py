"""list-experiment-definitions-unissued-next-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-experiment-definitions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["appconfig"]

_LABEL = {"sim2real": "appconfig-exp-def-forged-token"}
_FLAG = "token_flag"
_UNISSUED = "bm90LWEtdG9rZW4tZnJvbS10aGUtc2VydmljZQ"
_ID = re.compile(r"[a-z0-9]{4,7}")


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or reports one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListExperimentDefinitions refuses a NextToken the service never issued with
    BadRequestException, while the token it issued for the same filter continues the listing.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_ListExperimentDefinitions.html
    """
    ac = ctx.client("appconfig")
    gone = "ResourceNotFoundException"

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-extok-app-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id), gone))
    assert _ID.fullmatch(app_id), f"application id {app_id!r} is not 4-7 lowercase letters or digits"
    env_id = ac.create_environment(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-extok-env-"), Tags=_LABEL
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id), gone))
    assert _ID.fullmatch(env_id), f"environment id {env_id!r} is not 4-7 lowercase letters or digits"
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id,
        Name=ctx.unique_name("sim2real-extok-flags-"),
        LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags",
        Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id),
            gone,
        )
    )
    assert _ID.fullmatch(profile_id), f"profile id {profile_id!r} is not 4-7 lowercase letters or digits"
    body = {"version": "1", "flags": {_FLAG: {"name": _FLAG}}, "values": {_FLAG: {"enabled": True}}}
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id,
        ConfigurationProfileId=profile_id,
        Content=json.dumps(body).encode(),
        ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version
            ),
            gone,
        )
    )

    made: set[str] = set()
    for n in range(2):
        did = ac.create_experiment_definition(
            ApplicationIdentifier=app_id,
            Name=ctx.unique_name(f"sim2real-extok-d{n}-"),
            ConfigurationProfileIdentifier=profile_id,
            EnvironmentIdentifier=env_id,
            FlagKey=_FLAG,
            Control={"Weight": 50.0, "FlagValue": {"Enabled": True}},
            Treatments=[{"Weight": 50.0, "FlagValue": {"Enabled": False}}],
            AudienceRule='(eq $plan "trial")',
            Tags=_LABEL,
        )["Id"]
        ctx.on_cleanup(
            _teardown(
                lambda d=did: ac.delete_experiment_definition(
                    ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=d, DeleteType="DESTROY"
                ),
                gone,
            )
        )
        assert _ID.fullmatch(did), f"experiment definition id {did!r} is not 4-7 lowercase letters or digits"
        made.add(did)

    def _page(**extra):
        return ac.list_experiment_definitions(ApplicationIdentifier=app_id, MaxResults=1, **extra)

    deadline = time.monotonic() + 60
    first = _page()
    while not first.get("NextToken") and time.monotonic() < deadline:
        time.sleep(2)
        first = _page()
    assert len(made) == 2, "the two creates returned the same definition id"
    issued = first.get("NextToken")
    assert isinstance(issued, str) and 1 <= len(issued) <= 2048, (
        f"one of two definitions per page left NextToken {type(issued).__name__} of length "
        f"{len(issued) if isinstance(issued, str) else None}, expected a string of 1-2048 characters"
    )
    assert issued != _UNISSUED, "the issued NextToken equals the unissued one"
    head = [d["Id"] for d in first["Items"]]

    code, message = _refusal(lambda: _page(NextToken=_UNISSUED))
    assert code == "BadRequestException", f"an unissued NextToken was refused with {code!r}: {message!r}"
    expected = f"Invalid nextToken parameter {_UNISSUED}."
    assert message == expected, f"unissued NextToken message was {message!r}, expected {expected!r}"

    # The issued token is followed to the end; a trailing empty page is legal.
    tail: list[str] = []
    token = issued
    for _ in range(5):
        rest = _page(NextToken=token)
        tail.extend(d["Id"] for d in rest["Items"])
        token = rest.get("NextToken")
        if not token:
            break
    assert token is None, "the issued token led to a listing that did not end within five pages"
    assert sorted(head + tail) == sorted(made), (
        f"the issued token continued to {tail!r} after {head!r}; expected the two definitions {sorted(made)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
