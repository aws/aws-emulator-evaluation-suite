"""start-ingestion-uppercase-uuid-identifier-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-ingestion-uppercase-uuid-identifier-rejected"
GROUP = "validation"
SERVICES = ["appfabric"]

# AppFabric serves us-east-1, eu-west-1 and ap-northeast-1 only.
_REGION = "us-east-1"
_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _pattern_message(member):
    return (
        f"1 validation error detected: Value at '{member}' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: arn:.+$|{_UUID.pattern[:-1]}"
    )


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _ingestions(af, bundle):
    found, token = [], None
    while True:
        kwargs = {"appBundleIdentifier": bundle, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = af.list_ingestions(**kwargs)
        found.extend(page["ingestions"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:appfabric-app-bundle")
def run(ctx) -> None:
    """StartIngestion validates its ingestion identifier against a lowercase-hex UUID pattern:
    an uppercase UUID is refused as invalid, while the same UUID in lowercase passes validation
    and is looked up (and not found)."""
    af = ctx.client("appfabric", region=_REGION)
    bundle = af.create_app_bundle(
        clientToken=str(uuid.uuid4()), tags=[{"key": "sim2real", "value": CHECK}]
    )["appBundle"]["arn"]
    ctx.on_cleanup(_gone_ok(lambda b=bundle: af.delete_app_bundle(appBundleIdentifier=b)))

    candidate = str(uuid.uuid4())
    assert _UUID.match(candidate), f"generated identifier {candidate!r} is not lowercase hex"

    # Legal neighbour: the lowercase form clears validation and reaches the lookup.
    got = _refusal(lambda: af.start_ingestion(appBundleIdentifier=bundle, ingestionIdentifier=candidate))
    assert got == ("ResourceNotFoundException", "The specified ingestion does not exist"), (
        f"a well-formed unknown ingestion id answered {got!r}"
    )

    shouted = candidate.upper()
    got = _refusal(lambda: af.start_ingestion(appBundleIdentifier=bundle, ingestionIdentifier=shouted))
    expected = ("ValidationException", _pattern_message("ingestionIdentifier"))
    assert got == expected, f"an uppercase ingestion id answered {got!r}, expected {expected!r}"

    listed = _ingestions(af, bundle)
    assert listed == [], f"the bundle lists ingestions after a refused start: {listed!r}"
    read = af.get_app_bundle(appBundleIdentifier=bundle)["appBundle"]
    assert read["arn"] == bundle, f"GetAppBundle returned arn {read.get('arn')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
