"""security-configuration-describe-returns-each-created-member."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configuration-describe-returns-each-created-member"
GROUP = "security-configuration"
SERVICES = ["emr"]


def _drop_config(emr, name):
    """Delete one security configuration; only its not-found answer counts as already gone."""
    def undo():
        try:
            emr.delete_security_configuration(Name=name)
        except ClientError as exc:
            if exc.response.get("ErrorCode") != "ResourceNotFound":
                raise
    return undo


def _listed(emr, wanted):
    """{name: CreationDateTime} for the wanted names, over every ListSecurityConfigurations page."""
    seen = {}
    for page in emr.get_paginator("list_security_configurations").paginate():
        for summary in page["SecurityConfigurations"]:
            if summary["Name"] in wanted:
                assert summary["Name"] not in seen, f"{summary['Name']!r} listed twice"
                seen[summary["Name"]] = summary["CreationDateTime"]
    return seen


def _compare_members(label, sent, stored, path=""):
    """Assert every member ``sent`` holds comes back in ``stored`` with the same value."""
    for key, value in sent.items():
        where = f"{path}.{key}" if path else key
        assert key in stored, f"{label}: member {where} is missing from the described document"
        if isinstance(value, dict):
            assert isinstance(stored[key], dict), (
                f"{label}: {where} came back as {stored[key]!r}, expected an object"
            )
            _compare_members(label, value, stored[key], where)
        else:
            assert stored[key] == value, f"{label}: {where} is {stored[key]!r}, expected {value!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeSecurityConfiguration returns each member CreateSecurityConfiguration was given, per
    configuration, and the create's CreationDateTime is the one both reads report.
    """
    emr = ctx.client("emr")
    docs = {
        ctx.unique_name("sim2real-emr-secconf-imds2-"): {
            "EncryptionConfiguration": {
                "EnableInTransitEncryption": False,
                "EnableAtRestEncryption": False,
            },
            "InstanceMetadataServiceConfiguration": {
                "MinimumInstanceMetadataServiceVersion": 2,
                "HttpPutResponseHopLimit": 5,
            },
        },
        ctx.unique_name("sim2real-emr-secconf-imds1-"): {
            "InstanceMetadataServiceConfiguration": {
                "MinimumInstanceMetadataServiceVersion": 1,
                "HttpPutResponseHopLimit": 17,
            },
        },
    }

    created_at = {}
    for name, doc in docs.items():
        resp = emr.create_security_configuration(Name=name, SecurityConfiguration=json.dumps(doc))
        ctx.on_cleanup(_drop_config(emr, name))
        assert resp["Name"] == name, f"create answered Name {resp['Name']!r}, expected {name!r}"
        created_at[name] = resp["CreationDateTime"]

    for name, doc in docs.items():
        described = emr.describe_security_configuration(Name=name)
        assert described["Name"] == name, f"describe answered Name {described['Name']!r}"
        stored = json.loads(described["SecurityConfiguration"])
        _compare_members(name, doc, stored)
        assert set(stored) == set(doc), (
            f"{name}: top-level members {sorted(stored)!r}, expected {sorted(doc)!r}"
        )
        assert described["CreationDateTime"] == created_at[name], (
            f"{name}: describe CreationDateTime {described['CreationDateTime']!r} differs from "
            f"the create's {created_at[name]!r}"
        )

    listed = _listed(emr, set(docs))
    assert listed == created_at, (
        f"listed CreationDateTimes {listed!r} differ from the creates' {created_at!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
