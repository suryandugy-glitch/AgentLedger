import pytest
from fastapi.testclient import TestClient

from agentledger.main import create_app


@pytest.fixture
def runtime(tmp_path):
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'ledger.db'}",
        workspace_path=tmp_path / "workspace",
        snapshots_path=tmp_path / "snapshots",
        admin_token="test-admin",
    )
    with TestClient(app) as client:
        yield client
    app.state.engine.dispose()
