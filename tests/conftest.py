"""Shared fixtures for gqlstrike authz tests."""

from __future__ import annotations

import pytest

from gqlstrike.core.lab_schema import LabState, default_lab_state, lab_introspection
from gqlstrike.core.schema_model import model_from_introspection_schema


@pytest.fixture
def lab_protected() -> LabState:
    return default_lab_state("protected")


@pytest.fixture
def lab_open_node() -> LabState:
    return default_lab_state("open_node")


@pytest.fixture
def lab_open_nested() -> LabState:
    return default_lab_state("open_nested")


@pytest.fixture
def lab_public() -> LabState:
    return default_lab_state("public")


@pytest.fixture
def schema_model(lab_protected: LabState):
    return model_from_introspection_schema(lab_introspection(lab_protected))
