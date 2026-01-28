import configparser
from unittest.mock import patch, MagicMock, mock_open
from flask import Flask, Response
import requests

from scanners.threat_protection import CheckpointThreatProtection
from tp_responses import partially_found, complete_response, upload_response

default_conf = {
    "key": "mysecretapikey",
    "host": "testhost",
    "dump": False,
    "verify_cert": False,
    "timeout": 1,
    "wait_all_results": False,
    "cloud_api": False,
    "supported_mime_types": ["application/zip"],
    "scan_duration": 240
}

def setup_scanner_app(wait_all_results=False, cloud_api=False):
    """Helper to setup Flask app with scanner for tests.

    Args:
        wait_all_results: Whether to wait for all scan results
        cloud_api: Whether to use cloud API (True) or UserCheck API (False)
    """
    app = Flask('test')
    scanner = CheckpointThreatProtection()

    # Create a ConfigParser with test configuration
    config = configparser.ConfigParser()
    config.add_section("ThreatProtection")
    config.set("ThreatProtection", "host", default_conf["host"])
    config.set("ThreatProtection", "key", default_conf["key"])
    config.set("ThreatProtection", "verify_cert", "no")
    config.set("ThreatProtection", "timeout", str(default_conf["timeout"]))
    config.set("ThreatProtection", "dump_messages", "no")
    config.set("ThreatProtection", "wait_all_results", "yes" if wait_all_results else "no")
    config.set("ThreatProtection", "usercheck_api", "no" if cloud_api else "yes")
    config.set("ThreatProtection", "scan_duration", "240")

    # Mock the file open for supported_mime_types
    mime_types_content = "application/zip\n"
    with patch("builtins.open", mock_open(read_data=mime_types_content)):
        scanner.configure(config)

    app.scanner = scanner
    return app, scanner

class TPReply:
    def __init__(self, json_data, status_code = 200):
        self.json_data = json_data
        self.status_code = status_code

    def json(self):
        if not self.json_data:
            raise ValueError
        return self.json_data

def tp_reply(*args, **kwargs):
    if "partial" in kwargs["json"]["request"][0]["sha256"]:
        if "cloud" in kwargs["json"]["request"][0]["sha256"]:
            resp = {
                "response": [partially_found["response"][0]["te"]]
            }
            return TPReply(resp)
        return TPReply(partially_found)
    if "complete" in kwargs["json"]["request"][0]["sha256"]:
        return TPReply(complete_response)
    if "upload" in kwargs["json"]["request"][0]["sha256"]:
        return TPReply(upload_response)
    if "failed" in kwargs["json"]["request"][0]["sha256"]:
        return TPReply(upload_response, 404)
    if "invalid" in kwargs["json"]["request"][0]["sha256"]:
        return TPReply({"not-a-valid-key": ["test"]}, 200)


def tp_cloud_upload(*args, **kwargs):
    resp = {
        "response": [upload_response["response"][0]["te"]]
    }
    return TPReply(resp)


# Context managers for removing/replacing a key from dictionary and restoring
# it on exit
class RemovedKey():
    def __init__(self, dict_in, del_key):
        self.dict_in = dict_in
        self.del_key = del_key
        self.value = dict_in[del_key]

    def __enter__(self):
        del self.dict_in[self.del_key]

    def __exit__(self, e_type, e_value, trace):
        self.dict_in[self.del_key] = self.value

class ReplacedKey():
    def __init__(self, dict_in, rep_key, rep_value):
        self.dict_in = dict_in
        self.rep_key = rep_key
        self.rep_value = rep_value
        self.orig_value = dict_in[rep_key]

    def __enter__(self):
        self.dict_in[self.rep_key] = self.rep_value

    def __exit__(self, e_type, e_value, trace):
        self.dict_in[self.rep_key] = self.orig_value

def test_tp_api_partial_response():
    # Test with wait_all_results=False (default)
    app, scanner = setup_scanner_app(wait_all_results=False)

    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        ret = scanner.query_file("sha256", "partial")
        assert not isinstance(ret, Response)
        assert ret["severity"] == 0
        assert ret["analysis_assessment"] == "no-threat"
        assert ret["rationale"] == ["Result based on Threat Emulation"]

    # Test with wait_all_results=True
    app, scanner = setup_scanner_app(wait_all_results=True)
    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        ret = scanner.query_file("sha256", "partial")

        assert isinstance(ret, Response)
        assert ret.status_code == 204
        assert ret.json == { "message": "The file has not been scanned yet" }

        with RemovedKey(partially_found["response"][0]["te"], "av"):
            ret = scanner.query_file("sha256", "partial")
            assert ret.status_code == 204
            assert "The file has not been scanned yet" in ret.json["message"]

    # Test with wait_all_results=False for different response
    app, scanner = setup_scanner_app(wait_all_results=False)
    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        with RemovedKey(partially_found["response"][0]["te"], "av"):
            ret = scanner.query_file("sha256", "partial")
            assert not isinstance(ret, Response)
            assert ret["severity"] == 0

    # Test with wait_all_results=True and missing te field
    app, scanner = setup_scanner_app(wait_all_results=True)
    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        with RemovedKey(partially_found["response"][0]["te"], "te"):
            ret = scanner.query_file("sha256", "partial")
            assert ret.status_code == 500
            assert "no te result" in ret.json["message"]

    # Test with wait_all_results=False and missing status
    app, scanner = setup_scanner_app(wait_all_results=False)
    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        with RemovedKey(partially_found["response"][0]["te"]["te"], "status"):
            ret = scanner.query_file("sha256", "partial")
            assert ret.status_code == 500
            assert "no status in te entry" in ret.json["message"]

        with RemovedKey(partially_found["response"][0]["te"]["te"]["status"],
                        "code"):
            ret = scanner.query_file("sha256", "partial")
            assert ret.status_code == 500
            assert "status code missing" in ret.json["message"]

        with RemovedKey(partially_found["response"][0]["te"]["te"],
                        "combined_verdict"):
            ret = scanner.query_file("sha256", "partial")
            assert ret.status_code == 500
            assert "required response field missing" in ret.json["message"]

    # Test with wait_all_results=True and missing status in response
    app, scanner = setup_scanner_app(wait_all_results=True)
    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        with RemovedKey(partially_found["response"][0]["te"], "status"):
            ret = scanner.query_file("sha256", "partial")
            assert ret.status_code == 500
            assert "no status found" in ret.json["message"]

        ret = scanner.query_file("sha256", "invalid")
        assert ret.status_code == 500
        assert "response object missing" in ret.json["message"]

def test_tp_api_complete_response():
    app, scanner = setup_scanner_app()

    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        ret = scanner.query_file("sha256", "complete")
        assert not isinstance(ret, Response)
        assert ret["severity"] == 10
        assert ret["analysis_assessment"] == "Malicious"
        assert ret["rationale"] == ["Result based on Threat Emulation"]

        with RemovedKey(complete_response["response"][0]["te"]["te"],
                        "severity"):
            ret = scanner.query_file("sha256", "complete")
            assert ret.status_code == 500
            assert "required response field missing" in ret.json["message"]

        with ReplacedKey(complete_response["response"][0]["te"]["te"],
                         "severity", 3):
            ret = scanner.query_file("sha256", "complete")
            assert ret["severity"] == 9

        with ReplacedKey(complete_response["response"][0]["te"]["te"],
                         "severity", 2):
            ret = scanner.query_file("sha256", "complete")
            assert ret["severity"] == 7

        with ReplacedKey(complete_response["response"][0]["te"]["te"],
                         "severity", 1):
            ret = scanner.query_file("sha256", "complete")
            assert ret["severity"] == 3

    # Test same with wait_all_results=True
    app, scanner = setup_scanner_app(wait_all_results=True)
    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        with ReplacedKey(complete_response["response"][0]["te"]["te"],
                         "severity", 1):
            ret = scanner.query_file("sha256", "complete")
            assert ret["severity"] == 10
            assert ret["analysis_assessment"] == "Malicious"
            assert ret["rationale"] == ["Result based on Anti Virus"]

            with RemovedKey(complete_response["response"][0]["te"]["av"],
                            "malware_info"):
                ret = scanner.query_file("sha256", "complete")
                assert ret.status_code == 500
                assert "AV malware info missing" in ret.json["message"]

        with ReplacedKey(complete_response["response"][0]["te"]["te"],
                         "severity", 100):
            ret = scanner.query_file("sha256", "complete")
            assert ret.status_code == 500
            assert "unknown severity value" in ret.json["message"]

        with ReplacedKey(complete_response["response"][0]["te"]["status"],
                         "code", 1):
            ret = scanner.query_file("sha256", "complete")
            assert ret.status_code == 500
            assert "Unsupported status code" in ret.json["message"]

        with ReplacedKey(complete_response["response"][0]["te"]["status"],
                         "code", 1003):
            ret = scanner.query_file("sha256", "complete")
            assert ret.status_code == 204
            assert "The file has not been scanned yet" in ret.json["message"]

        with ReplacedKey(complete_response["response"][0]["te"]["status"],
                         "code", 1004):
            ret = scanner.query_file("sha256", "complete")
            assert ret.status_code == 404
            assert "There is no report for this file" in ret.json["message"]

        with ReplacedKey(complete_response["response"][0]["te"]["status"],
                         "code", 1007):
            ret = scanner.query_file("sha256", "complete")
            assert ret.status_code == 406
            assert "This file type is not supported" in ret.json["message"]


        ret = scanner.query_file("sha256", "failed")
        assert ret.status_code == 500
        assert "unexpected query status code" in ret.json["message"]

        with RemovedKey(complete_response, "response"):
            ret = scanner.query_file("sha256", "complete")
            assert ret.status_code == 500
            assert "non-json response" in ret.json["message"]



def test_tp_api_upload():
    app, scanner = setup_scanner_app()

    with app.app_context(), patch("requests.post", side_effect=tp_reply):
        ret = scanner.upload_file("sha256", "upload", "test.zip",
                                            b"binarydata")
        assert ret.status_code == 202
        assert "File has been accepted for processing" in ret.json["message"]

        with RemovedKey(upload_response["response"][0]["te"], "status"):
            ret = scanner.upload_file("sha256", "upload", "test.zip",
                                                b"binarydata")
            assert ret.status_code == 500
            assert "no status found" in ret.json["message"]

        with RemovedKey(upload_response["response"][0], "te"):
            ret = scanner.upload_file("sha256", "upload", "test.zip",
                                                b"binarydata")
            assert ret.status_code == 500
            assert "te entry missing for UserCheck" in ret.json["message"]

        with ReplacedKey(upload_response["response"][0]["te"]["status"],
                         "code", 1007):
            ret = scanner.upload_file("sha256", "upload", "test.zip",
                                                b"binarydata")
            assert ret.status_code == 406
            assert "file type is not supported" in ret.json["message"]

        with ReplacedKey(upload_response["response"][0]["te"]["status"],
                         "code", 1005):
            ret = scanner.upload_file("sha256", "upload", "test.zip",
                                                b"binarydata")
            assert ret.status_code == 429
            assert "submission limit exceeded" in ret.json["message"]

        ret = scanner.upload_file("sha256", "upload", "test.zip",
                                            "binarydata")
        assert ret.status_code == 400
        assert "base64 encoding failed" in ret.json["message"]

        ret = scanner.upload_file("sha256", "failed", "test.zip",
                                            b"binarydata")
        assert ret.status_code == 500
        assert "unexpected response from TPAPI" in ret.json["message"]

        with RemovedKey(upload_response, "response"):
            ret = scanner.upload_file("sha256", "upload", "test.zip",
                                                b"binarydata")
            assert ret.status_code == 500
            assert "non-json response" in ret.json["message"]

        ret = scanner.upload_file("sha256", "invalid", "test.zip",
                                            b"binarydata")
        assert ret.status_code == 500
        assert "response object missing" in ret.json["message"]

def test_tp_api_exceptions():
    app, scanner = setup_scanner_app()
    app.scanner = scanner

    with app.app_context(), patch("requests.post",
                                  side_effect=[requests.exceptions.SSLError,
                                               requests.exceptions.SSLError,
                                               requests.ConnectionError,
                                               requests.Timeout,
                                               requests.RequestException]):
        ret = scanner.query_file("sha256", "partial")
        assert ret.status_code == 500
        assert "TLS error during TPAPI request" in ret.json["message"]

        ret = scanner.upload_file("sha256", "upload", "test.zip",
                                            b"binarydata")
        assert ret.status_code == 500
        assert "TLS error during TPAPI request" in ret.json["message"]

        ret = scanner.query_file("sha256", "partial")
        assert ret.status_code == 503
        assert "Service is temporarily unavailable" in ret.json["message"]

        ret = scanner.query_file("sha256", "partial")
        assert ret.status_code == 503
        assert "Service is temporarily unavailable" in ret.json["message"]

        ret = scanner.query_file("sha256", "partial")
        assert ret.status_code == 500
        assert "exception during TPAPI request" in ret.json["message"]

def test_cloud_api():
    app, scanner = setup_scanner_app(cloud_api=True)

    with app.app_context():
        with patch("requests.post", side_effect=tp_reply):
            ret = scanner.query_file("sha256", "partialcloud")
            assert not isinstance(ret, Response)
            assert ret["severity"] == 0
            assert ret["analysis_assessment"] == "no-threat"
            assert ret["rationale"] == ["Result based on Threat Emulation"]

        with patch("requests.post", side_effect=tp_cloud_upload):
            ret = scanner.upload_file("sha256", "uploadcloud", "test.zip",
                                                b"binarydata")
            assert ret.status_code == 202
            assert "File has been accepted for processing" in ret.json["message"]



def file_query(hash_type, filehash):
    try:
        resp = {
            "response": [complete_response["response"][0]["te"]]
        }
    except KeyError:
        return (True, TPReply(None))
    return (True, TPReply(resp))

class TextResponse():
    def __init__(self, data):
        self.text = data

def get_report(url):
    assert "https://testhost:18194/tecloud/api/v1/file/download?id=" in url
    assert "1F3F1CF5-4F00-0E42-A6D1-97D79DC89985" in url or \
        "5167714B-609B-D049-8F9F-F4FDA506BA6F" in url

    return (True, TextResponse(b"binaryreportdata"))

def check_send_file_params(*args, **kwargs):
    assert kwargs["mimetype"] == "application/zip"
    assert kwargs["download_name"] == "reports-filehash_report.zip"

def test_reports_api():
    app, scanner = setup_scanner_app(cloud_api=True)

    with app.app_context(), \
         patch("scanners.threat_protection._make_file_query", side_effect=file_query):

        with RemovedKey(complete_response, "response"):
            ret = scanner.get_reports("hashtype", "filehash")
            assert ret.status_code == 500
            assert "non-json response" in ret.json["message"]

        with RemovedKey(complete_response["response"][0]["te"], "te"):
            ret = scanner.get_reports("hashtype", "filehash")
            assert ret.status_code == 500
            assert "no te result" in ret.json["message"]

        with RemovedKey(complete_response["response"][0]["te"]["te"], "images"):
            ret = scanner.get_reports("hashtype", "filehash")
            assert ret.status_code == 500
            assert "images data missing" in ret.json["message"]

        with RemovedKey(
                complete_response["response"][0]["te"]["te"]["images"][0],
                "report"):
            ret = scanner.get_reports("hashtype", "filehash")
            assert ret.status_code == 500
            assert "report missing" in ret.json["message"]

        with RemovedKey(
                complete_response["response"][0]["te"]["te"]["images"][0]["report"],
                "full_report"):
            ret = scanner.get_reports("hashtype", "filehash")
            assert ret.status_code == 500
            assert "full report missing" in ret.json["message"]

        with patch("scanners.threat_protection._do_post", side_effect=get_report), \
             patch("scanners.threat_protection.send_file",
                   side_effect=check_send_file_params):
            scanner.get_reports("hashtype", "reports-filehash")

            with patch("scanners.threat_protection._fetch_te_image_reports",
                       side_effect=[(True, [])]):
                ret = scanner.get_reports("hashtype",
                                                    "reports-filehash")
                assert "There were no reports for this file" in ret


        with ReplacedKey(complete_response["response"][0]["te"]["te"]["status"],
                         "code", 1004):
            ret = scanner.get_reports("hashtype", "filehash")
            assert ret.status_code == 404
            assert "There is no report for this file" in ret.json["message"]

