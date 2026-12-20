import sys

import pytest

sys.path.insert(0, "/checks")
pytest.importorskip("partner")          # present only on the p07 checkpoints
import db


def test_the_server_stores_only_a_hash_of_each_key():
    keys = db.rows("SELECT key_hash, env FROM api_keys")
    assert keys and all(len(k["key_hash"]) == 64 and not k["key_hash"].startswith("fdk_") for k in keys)
    assert {"test", "production"} <= {k["env"] for k in keys}
