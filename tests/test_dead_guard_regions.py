import ast
import textwrap

import pytest

from actenon_scan.detectors.guards import check_guard


def _guarded(source: str) -> bool:
    tree = ast.parse(source)
    sink = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "dangerous"
    )
    return check_guard(tree, sink.lineno, ["authorize"], sink_node=sink).guarded


@pytest.mark.parametrize(
    "region",
    [
        "False and authorize(resource_id)",
        "True or authorize(resource_id)",
        "if False:\n        authorize(resource_id)",
        "if True:\n    pass\nelse:\n    authorize(resource_id)",
        "while False:\n        authorize(resource_id)",
        "for _ in range(0):\n        authorize(resource_id)",
        "for _ in []:\n        authorize(resource_id)",
        "result = authorize(resource_id) if False else True",
        "[authorize(resource_id) for _ in range(0)]",
        "[value for value in [1] if False if authorize(resource_id)]",
    ],
)
def test_guard_in_statically_unexecuted_region_does_not_suppress_finding(region: str) -> None:
    source = (
        "def handle(resource_id):\n"
        + textwrap.indent(textwrap.dedent(region), "    ")
        + "\n    dangerous(resource_id)\n"
    )
    assert not _guarded(source)


@pytest.mark.parametrize(
    "region",
    [
        "if True:\n        authorize(resource_id)",
        "if False:\n    pass\nelse:\n    authorize(resource_id)",
        "while True:\n        authorize(resource_id)\n        break",
        "for _ in range(1):\n        authorize(resource_id)",
        "result = authorize(resource_id) if True else True",
        "[authorize(resource_id) for _ in [1]]",
    ],
)
def test_guard_in_reachable_region_still_suppresses_finding(region: str) -> None:
    source = (
        "def handle(resource_id):\n"
        + textwrap.indent(textwrap.dedent(region), "    ")
        + "\n    dangerous(resource_id)\n"
    )
    assert _guarded(source)
