"""list-data-catalogs-summary-agrees-with-get-data-catalog."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-data-catalogs-summary-agrees-with-get-data-catalog"
GROUP = "data-catalogs"
SERVICES = ["athena"]

# GetDataCatalog reports Status for a GLUE catalog and omits it for a LAMBDA catalog.
_GET_STATUS = {"GLUE": "CREATE_COMPLETE", "LAMBDA": None}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _gone(undo, *missing: str):
    """Cleanup running ``undo``; only the resource's own not-found codes count as done."""
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return _run


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return {}\n")
    return buf.getvalue()


def _function(ctx) -> str:
    """A minimal function the LAMBDA catalog names; never invoked."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role = ctx.unique_name("sim2real-athcat-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-athcat-fn-")[:64]
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role takes a few seconds before Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}", arn
    ), f"function ARN has an unexpected form: {arn!r}"
    return arn


def _summaries(athena, wanted: set[str]) -> dict[str, dict]:
    """ListDataCatalogs summaries for ``wanted``, polled until every one is listed."""
    deadline = time.monotonic() + 60.0
    while True:
        seen = {}
        for page in athena.get_paginator("list_data_catalogs").paginate():
            for item in page["DataCatalogsSummary"]:
                if item["CatalogName"] in wanted:
                    seen[item["CatalogName"]] = item
        if set(seen) == wanted or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GLUE and a LAMBDA catalog show the same Type in ListDataCatalogs and GetDataCatalog;
    the list says Status CREATE_COMPLETE for both, GetDataCatalog for GLUE only.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_DataCatalogSummary.html
    """
    athena = ctx.client("athena")
    fn_arn = _function(ctx)
    created = {
        ctx.unique_name("sim2real-athcat-glue-"): ("GLUE", {"catalog-id": ctx.account}),
        ctx.unique_name("sim2real-athcat-lambda-"): ("LAMBDA", {"function": fn_arn}),
    }
    for name, (kind, params) in created.items():
        athena.create_data_catalog(
            Name=name, Type=kind, Parameters=params,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda n=name: athena.delete_data_catalog(Name=n))

    listed = _summaries(athena, set(created))
    assert set(listed) == set(created), (
        f"ListDataCatalogs must list both created catalogs, found {sorted(listed)!r}"
    )

    for name, (kind, _) in created.items():
        summary = listed[name]
        detail = athena.get_data_catalog(Name=name)["DataCatalog"]
        assert detail["Name"] == name, (
            f"GetDataCatalog returned name {detail['Name']!r}, sent {name!r}"
        )
        assert summary["Type"] == kind and detail["Type"] == kind, (
            f"{kind} catalog: list Type {summary.get('Type')!r}, get Type {detail.get('Type')!r}"
        )
        assert summary.get("Status") == "CREATE_COMPLETE", (
            f"{kind} catalog is created synchronously, listed Status {summary.get('Status')!r}"
        )
        assert detail.get("Status") == _GET_STATUS[kind], (
            f"{kind} catalog: GetDataCatalog Status {detail.get('Status')!r}, "
            f"expected {_GET_STATUS[kind]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
