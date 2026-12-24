import pytest
from fastapi.testclient import TestClient

from backend.app.main import app


@pytest.mark.parametrize("path,media,marker", [
    ("/", "text/html", "Autonomous SOC Analyst"),
    ("/styles.css", "text/css", "#090d14"),
    ("/app.js", "javascript", "Испытание жюри"),
])
def test_local_ui(path, media, marker):
    response = TestClient(app).get(path)
    assert response.status_code == 200
    assert media in response.headers["content-type"]
    assert marker in response.text
    assert "https://" not in response.text
