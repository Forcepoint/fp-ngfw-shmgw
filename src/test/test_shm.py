import pytest
from unittest.mock import MagicMock
from flask import Flask
import scanners  # Import to register scanner providers
from shm import shm_api

app = Flask(__name__)
app.register_blueprint(shm_api)

@pytest.fixture()
def client():
    app.testing = True
    # Initialize scanner singleton for each test
    app.scanner = MagicMock()
    app.scanner.get_supported_file_types.return_value = ["application/zip"]
    app.scanner.get_analysis_duration.return_value = 100
    app.scanner.config = {"dump": False}
    with app.test_client() as client:
        yield client

def test_get_file(client):
    ret = client.get("file/nohashheader")
    assert ret.status_code == 400
    assert "unsupported or invalid hash type" in ret.json["message"]

    mock_scanner = MagicMock()
    mock_scanner.query_file.return_value = {}
    mock_scanner.config = {"dump": False}
    app.scanner = mock_scanner

    sha256 = "a" * 64
    ret = client.get(f"file/{sha256}", headers={"X-Filehash-Type": "sha256"})
    assert ret.status_code == 200
    mock_scanner.query_file.assert_called_once_with("sha256", sha256)

    mock_scanner.reset_mock()
    sha1 = "a" * 40
    ret = client.get(f"file/{sha1}", headers={"X-Filehash-Type": "sha1"})
    assert ret.status_code == 200
    mock_scanner.query_file.assert_called_once_with("sha1", sha1)

    mock_scanner.reset_mock()
    sha512 = "a" * 128
    ret = client.get(f"file/{sha512}", headers={"X-Filehash-Type": "sha512"})
    assert ret.status_code == 200
    mock_scanner.query_file.assert_called_once_with("sha512", sha512)

    sha1 = "a" * 39
    ret = client.get(f"file/{sha1}", headers={"X-Filehash-Type": "sha1"})
    assert ret.status_code == 400
    assert "unsupported or invalid hash type" in ret.json["message"]

def test_upload_file(client):
    ret = client.put("file/nohashheader")
    assert ret.status_code == 400
    assert "filename missing" in ret.json["message"]

    ret = client.put("file/nohashheader?filename=name")
    assert ret.status_code == 400
    assert "unsupported or invalid hash type" in ret.json["message"]

    mock_scanner = MagicMock()
    mock_scanner.upload_file.return_value = {}
    mock_scanner.config = {"dump": False}
    app.scanner = mock_scanner

    sha256 = "a" * 64
    ret = client.put(f"file/{sha256}?filename=name", headers={"X-Filehash-Type": "sha256"})
    assert ret.status_code == 200
    mock_scanner.upload_file.assert_called_once()

    mock_scanner.reset_mock()
    sha1 = "a" * 40
    ret = client.put(f"file/{sha1}?filename=name", headers={"X-Filehash-Type": "sha1"})
    assert ret.status_code == 200
    mock_scanner.upload_file.assert_called_once()

    mock_scanner.reset_mock()
    sha512 = "a" * 128
    ret = client.put(f"file/{sha512}?filename=name", headers={"X-Filehash-Type": "sha512"})
    assert ret.status_code == 200
    mock_scanner.upload_file.assert_called_once()

    sha1 = "a" * 39
    ret = client.put(f"file/{sha1}?filename=name", headers={"X-Filehash-Type": "sha1"})
    assert ret.status_code == 400
    assert "unsupported or invalid hash type" in ret.json["message"]

def test_completed(client):
    ret = client.get("/completed")

    assert ret.status_code == 200
    assert "tasks" in ret.json
    assert len(ret.json["tasks"]) == 0
    assert "more_results_available" in ret.json
    assert ret.json["more_results_available"] == 0
    assert "before" in ret.json
    assert "after" in ret.json

def test_info(client):
    app.scanner.get_vendor_name.return_value = "TestVendor"

    ret = client.get("/info")

    assert ret.status_code == 200
    assert ret.json["supported-file-types"] == ["application/zip"]
    assert ret.json["analysis-duration"] == 100
    assert ret.json["vendor-name"] == "TestVendor"

    for key in ["supported-file-hashes", "vendor-name", "supported-file-size",
                "license-expiration", "submission-count", "submission-limit",
                "submission-reset-time"]:
        assert key in ret.json

def test_report(client):
    # First test: invalid hash length - shm.py validation should catch this
    ret = client.get("report/hash")
    assert ret.status_code == 400

    # Second test: scanner raises NotImplementedError should return 404
    app.scanner.get_reports.side_effect = NotImplementedError("Reports require Cloud API")
    filehash = "a" * 40
    ret = client.get(f"report/{filehash}")
    assert ret.status_code == 404

    # Third test: valid cloud_api scanner returns reports
    app.scanner.get_reports.side_effect = None
    app.scanner.get_reports.return_value = {}

    filehash = "a" * 40
    ret = client.get(f"report/{filehash}")
    assert ret.status_code == 200
    app.scanner.get_reports.assert_called_with("sha1", filehash)

    app.scanner.reset_mock()
    app.scanner.get_reports.return_value = {}
    filehash = "a" * 64
    ret = client.get(f"report/{filehash}")
    assert ret.status_code == 200
    app.scanner.get_reports.assert_called_with("sha256", filehash)
