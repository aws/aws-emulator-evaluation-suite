"""stop-ingestion-uppercase-bundle-identifier-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-ingestion-uppercase-bundle-identifier-rejected"
GROUP = "validation"
SERVICES = ["appfabric"]

# AppFabric serves us-east-1, eu-west-1 and ap-northeast-1 only.
_REGION = "us-east-1"
_ID_PATTERN = "arn:.+$|^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
_BUNDLE_ARN = re.compile(
    r"^arn:aws[a-z-]*:appfabric:[a-z0-9-]+:\d{12}:appbundle/"
    r"([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$"
)


def _error_of(call):
    """The (code, message) pair ``call`` is refused with; an accepted call fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {outcome!r}")


def _delete_bundle(af, arn):
    try:
        af.delete_app_bundle(appBundleIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:appfabric-app-bundle")
def run(ctx) -> None:
    """StopIngestion accepts an app bundle by its lowercase UUID as well as its ARN, but refuses
    the same UUID in uppercase as a pattern violation before looking anything up."""
    af = ctx.client("appfabric", region=_REGION)
    arn = af.create_app_bundle(
        clientToken=str(uuid.uuid4()), tags=[{"key": "sim2real", "value": CHECK}]
    )["appBundle"]["arn"]
    ctx.on_cleanup(lambda a=arn: _delete_bundle(af, a))

    parsed = _BUNDLE_ARN.match(arn)
    assert parsed, f"the app bundle ARN does not end in appbundle/<uuid>: shape {len(arn)} chars"
    bundle_id = parsed.group(1)
    missing = str(uuid.uuid4())

    # Control: the lowercase bundle UUID resolves the bundle, so the lookup reaches the ingestion.
    by_id = _error_of(lambda: af.stop_ingestion(appBundleIdentifier=bundle_id, ingestionIdentifier=missing))
    absent = ("ResourceNotFoundException", "The specified ingestion does not exist")
    assert by_id == absent, f"StopIngestion addressed by the bundle UUID answered {by_id!r}"
    # Control: the bundle ARN resolves the same bundle and reaches the same ingestion lookup.
    by_arn = _error_of(lambda: af.stop_ingestion(appBundleIdentifier=arn, ingestionIdentifier=missing))
    assert by_arn == absent, f"StopIngestion addressed by the bundle ARN answered {by_arn!r}"

    upper = _error_of(
        lambda: af.stop_ingestion(appBundleIdentifier=bundle_id.upper(), ingestionIdentifier=missing)
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'appBundleIdentifier' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_ID_PATTERN}",
    )
    assert upper == want, f"an uppercase bundle UUID answered {upper!r}, expected {want!r}"

    # The bundle is unchanged and still addressable by its UUID after the refusal.
    fetched = af.get_app_bundle(appBundleIdentifier=bundle_id)["appBundle"]
    assert fetched["arn"] == arn, f"GetAppBundle by UUID returned a different bundle ({fetched!r})"
    pages = af.list_ingestions(appBundleIdentifier=arn, maxResults=100)
    assert pages["ingestions"] == [] and not pages.get("nextToken"), (
        f"the bundle lists ingestions after a refused stop: {pages['ingestions']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
