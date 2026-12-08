"""job-schema-version-past-latest-not-found."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'job-schema-version-past-latest-not-found'
GROUP = 'catalog'
SERVICES = ['sagemaker']

_CATEGORIES = ("AgentRFT", "AgentRFTEvaluation")


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _parse(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def _advertised(sm, category: str) -> list:
    versions, kwargs = [], {"JobCategory": category, "MaxResults": 100}
    while True:
        page = sm.list_job_schema_versions(**kwargs)
        versions += [s["JobConfigSchemaVersion"] for s in page["JobConfigSchemas"]]
        if not page.get("NextToken"):
            return versions
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Every advertised job schema version is describable and a versionless describe returns the
    highest one, while the version one patch past it is refused as not found for that category.
    """
    sm = ctx.client("sagemaker")
    for category in _CATEGORIES:
        versions = _advertised(sm, category)
        assert versions, f"ListJobSchemaVersions advertised no version for {category!r}"
        for version in versions:
            got = sm.describe_job_schema_version(
                JobCategory=category, JobConfigSchemaVersion=version)
            echo = (got["JobCategory"], got["JobConfigSchemaVersion"])
            assert echo == (category, version), f"describing {version!r} of {category!r} gave {echo!r}"
            doc = json.loads(got["JobConfigSchema"])
            assert doc.get("type") == "object" and isinstance(doc.get("properties"), dict), (
                f"the {category!r} {version!r} schema is not an object schema: {sorted(doc)!r}")

        latest = max(versions, key=_parse)
        plain = sm.describe_job_schema_version(JobCategory=category)
        assert plain["JobConfigSchemaVersion"] == latest, (
            f"a versionless describe of {category!r} returned {plain['JobConfigSchemaVersion']!r}"
            f", not the highest advertised {latest!r}")

        major, minor, patch = _parse(latest)
        beyond = f"{major}.{minor}.{patch + 1}"
        code, message = _refusal(lambda c=category, v=beyond: sm.describe_job_schema_version(
            JobCategory=c, JobConfigSchemaVersion=v))
        assert code == "ResourceNotFound", f"describing unpublished {beyond!r} gave {code!r}"
        expected = f"Schema version {beyond} not found for job category {category}"
        assert message == expected, f"refusal message {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
