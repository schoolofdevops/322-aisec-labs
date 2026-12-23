"""Fixture shared by the Project 13 tests. Imported by each test module, not kept in a conftest.py, so that ./findesk test all does not meet two conftest modules."""
import sys

import pytest

sys.path.insert(0, "/checks")


@pytest.fixture(autouse=True)
def on_the_p13_checkpoints():
    """The Project 13 tests need the stand-in provider and the services, which exist only on the p13 checkpoints. They need no running gateway."""
    pytest.importorskip("provider")
