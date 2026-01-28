"""Threat Protection API client for Checkpoint scanning services."""

import base64
import configparser
import io
import json
import os
import zipfile
from typing import Dict, Any

import requests
from flask import current_app, send_file

import shm_response as shm
import util
from file_scan_provider import FileScanProvider, register_scanner

PROTOCOL_VERSION = "1.1"

TP_STATUS_FOUND = 1001
TP_STATUS_UPLOAD_SUCCESS = 1002
TP_STATUS_PENDING = 1003
TP_STATUS_NOT_FOUND = 1004
TP_STATUS_NO_QUOTA = 1005
TP_STATUS_PARTIALLY_FOUND = 1006
TP_STATUS_FILE_TYPE_NOT_SUPPORTED = 1007
TP_STATUS_BAD_REQUEST = 1008
TP_STATUS_INTERNAL_ERROR = 1009
TP_STATUS_FORBIDDEN = 1010
TP_STATUS_NOT_ENOUGH_RESOURCES = 1011


_severity_to_reputation = {
    4: shm.FFP_REPUTATION_MALICIOUS,
    3: shm.FFP_REPUTATION_HIGH_RISK,
    2: shm.FFP_REPUTATION_MEDIUM_RISK,
    1: shm.FFP_REPUTATION_LOW_RISK,
    0: shm.FFP_REPUTATION_TRUSTWORTHY
}

class TPParseError(Exception):
    """Exception for Threat Protection API response parsing errors."""
    def __init__(self, msg):
        self.shm_response = shm.internal_server_error(msg)

class TPResponse():
    """Parser for Threat Protection API responses."""
    def __init__(self, json_response):
        response_object = json_response.get("response")

        if not response_object:
            raise TPParseError("response object missing")
        if not isinstance(response_object, list):
            raise TPParseError("response not a list")
        if len(response_object) != 1:
            raise TPParseError("unexpected response length")

        response_entry = response_object[0]
        te_result = response_entry.get("te")
        av_result = response_entry.get("av")
        status = response_entry.get("status")

        if not status:
            # Try to parse UserCheck result, which has one more nesting level,
            # if status is missing from top level result
            version = response_entry.get("protocol_version")
            if not version:
                raise TPParseError("no version provided")
            if version != PROTOCOL_VERSION:
                raise TPParseError("unsupported protocol version")
            te = response_entry.get("te")
            if not te:
                raise TPParseError("te entry missing for UserCheck API")
            te_result = te.get("te")
            av_result = te.get("av")
            status = te.get("status")

        if not status:
            raise TPParseError("no status found")
        if not te_result:
            raise TPParseError("no te result")

        self.te = te_result
        self.av = av_result
        self.status = status

    def _status_code_to_response(self, code):
        """Map TP status code to SHM response."""
        code_to_response = {
            TP_STATUS_UPLOAD_SUCCESS: shm.file_uploaded(),
            TP_STATUS_PENDING: shm.pending(),
            TP_STATUS_NOT_FOUND: shm.not_found(),
            TP_STATUS_NO_QUOTA: shm.submission_limit_exceeded(),
            TP_STATUS_PARTIALLY_FOUND: shm.pending(),
            TP_STATUS_FILE_TYPE_NOT_SUPPORTED: shm.unsupported(),
            TP_STATUS_BAD_REQUEST: shm.invalid_request(),
            TP_STATUS_INTERNAL_ERROR: shm.internal_server_error(),
            TP_STATUS_FORBIDDEN: shm.forbidden(),
            TP_STATUS_NOT_ENOUGH_RESOURCES: shm.service_unavailable()
        }

        if code in code_to_response:
            return code_to_response[code]

        return shm.internal_server_error(
            f"Unsupported status code {code}")

    def _te_found_to_response(self, verdict, severity):
        """Convert Threat Emulation verdict to SHM response."""
        if verdict.lower() == "benign":
            return shm.benign("Result based on Threat Emulation")
        if verdict.lower() == "malicious":
            reputation = _severity_to_reputation.get(severity)
            if not reputation:
                return shm.internal_server_error(
                    f"unknown severity value: {severity}")
            return shm.malicious(reputation, "Result based on Threat Emulation")
        return shm.internal_server_error(
            f"unknown verdict: {verdict}")

    def _get_status_code(self, global_status=False):
        """Extract status code from response."""
        if global_status:
            status = self.status
        else:
            status = self.te.get("status")
            if status is None:
                raise TPParseError("no status in te entry")

        status_code = status.get("code")

        if not status_code:
            raise TPParseError("status code missing")
        return status_code

    def _get_te_verdict(self):
        """Extract Threat Emulation verdict and severity."""
        verdict = self.te.get("combined_verdict")
        severity = self.te.get("severity")

        if verdict is None or severity is None:
            raise TPParseError("required response field missing")
        return (verdict, severity)

    def get_te_response(self):
        """Get SHM response based on Threat Emulation results."""
        try:
            status_code = self._get_status_code()
            if status_code != TP_STATUS_FOUND:
                return self._status_code_to_response(status_code)

            verdict, severity = self._get_te_verdict()
            return self._te_found_to_response(verdict, severity)
        except TPParseError as e:
            return e.shm_response

    def _get_av_severity(self):
        """Extract Anti Virus severity level."""
        malware_info = self.av.get("malware_info")

        if not malware_info:
            raise TPParseError("AV malware info missing")
        severity = malware_info.get("severity")

        if severity is None:
            raise TPParseError("no AV severity")
        return severity

    def _av_found_to_response(self, av_severity):
        """Convert Anti Virus severity to SHM response."""
        if av_severity == 0:
            return shm.benign("Result based on Anti Virus")

        reputation = _severity_to_reputation.get(av_severity)
        if not reputation:
            return shm.internal_server_error(
                f"unknown severity value: {av_severity}")
        return shm.malicious(reputation, "Result based on Anti Virus")

    def get_combined_response(self):
        """Get SHM response combining TE and AV results (use higher severity)."""
        try:
            status_code = self._get_status_code(global_status=True)
            if status_code != TP_STATUS_FOUND:
                return self._status_code_to_response(status_code)

            te_verdict, te_severity = self._get_te_verdict()
            av_severity = self._get_av_severity()

            if av_severity > te_severity:
                return self._av_found_to_response(av_severity)
            return self._te_found_to_response(te_verdict, te_severity)
        except TPParseError as e:
            return e.shm_response

    def get_te_images(self):
        """Extract Threat Emulation image data for report generation."""
        code = self._get_status_code()

        if code != TP_STATUS_FOUND:
            return []

        images = self.te.get("images")
        if not images:
            raise TPParseError("images data missing")
        return images

def _make_query_response(response):
    """Parse query response and convert to SHM format."""
    if response.status_code == 200:
        try:
            data = response.json()
            util.dump_json(data)

            r = TPResponse(data)
            if current_app.scanner.config["wait_all_results"]:
                return r.get_combined_response()
            return r.get_te_response()
        except ValueError:
            return shm.internal_server_error("non-json response")
        except TPParseError as e:
            return e.shm_response

    return shm.internal_server_error("unexpected query status code")

def _do_post(url, request=None, files = None):
    """POST request to TPAPI with SSL verification and timeout handling."""
    if not current_app.scanner.config["verify_cert"]:
        cert = False
    else:
        cert = current_app.scanner.config["cert"]

    connect_timeout = int(current_app.scanner.config["timeout"])
    # Server will be slower to respond especially, when uploading files
    read_timeout = 4 * connect_timeout
    try:
        if files:
            return (True, requests.post(url, files=files, verify=cert,
                                        timeout=(connect_timeout, read_timeout)))
        return (True, requests.post(url, json=request, verify=cert,
                                    timeout=(connect_timeout, read_timeout)))
    except requests.exceptions.SSLError as e:
        return (False, shm.internal_server_error(f"TLS error during TPAPI request: {e}"))
    except (requests.ConnectionError, requests.Timeout):
        return (False, shm.service_unavailable())
    except requests.RequestException as e:
        return (False, shm.internal_server_error(f"exception during TPAPI request: {e}"))

def _api_base_url():
    """Construct base URL for TPAPI endpoints."""
    url = "https://" + current_app.scanner.config["host"]
    if not current_app.scanner.config["cloud_api"]:
        url += "/UserCheck/TPAPI"
    else:
        if not ":" in current_app.scanner.config["host"]:
            url += ":18194"
        url += "/tecloud/api/v1/file/"
    return url

def _make_request(data, file_data):
    """Build and send TPAPI request with proper formatting."""
    url = _api_base_url()
    if current_app.scanner.config["cloud_api"]:
        if not file_data:
            url += "query"
        else:
            url += "upload"

    request = { "request": [ data ] }

    util.dump_json(request)

    if file_data:
        files = {
            "request": ("request", json.dumps(request), "application/json"),
            "file": (data["file_orig_name"], file_data, "application/octet-stream")
        }

        return _do_post(url, None, files)
    return _do_post(url, request, None)

def _make_file_query(hash_type, filehash):
    """Create file query request for TPAPI."""
    data = {
        hash_type: filehash,
        "features": [ "te", "av"],
        "te": {},
        "av": {}
    }

    if not current_app.scanner.config["cloud_api"]:
        data.update({
            "protocol_version": PROTOCOL_VERSION,
            "request_name": "QueryFile",
            "api_key": current_app.scanner.config["key"]
        })

    return _make_request(data, None)

def _handle_upload_response(response):
    """Parse upload response from TPAPI."""
    if response.status_code == 200:
        try:
            response_data = response.json()
            util.dump_json(response_data)

            r = TPResponse(response_data)

            return r.get_combined_response()
        except ValueError:
            return shm.internal_server_error("non-json response")
        except TPParseError as e:
            return e.shm_response

    return shm.internal_server_error("unexpected response from TPAPI")

def _fetch_te_image_reports(te_images):
    """Download report files for each TE image."""
    reports = []
    for image in te_images:
        report = image.get("report")
        if not report:
            return (False,
                    shm.internal_server_error("report missing from response"))

        full_report = report.get("full_report")
        if not full_report:
            return (False,
                    shm.internal_server_error("full report missing from response"))

        url = _api_base_url()
        url += "download?id=" + full_report

        success, report_data = _do_post(url)
        if not success:
            return (False, report_data)
        report_bytes = base64.b64decode(report_data.text)
        reports.append((full_report, report_bytes))
    return (True, reports)


def _get_reports_for_te_images(te_images, filehash):
    """Create ZIP archive of TE reports for download."""
    success, reports = _fetch_te_image_reports(te_images)
    if not success:
        return reports

    if len(reports) == 0:
        return "There were no reports for this file"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rep in reports:
            zf.writestr(rep[0] + ".tar.gz", rep[1])

    buf.seek(0)

    return send_file(buf, mimetype="application/zip", as_attachment=True,
                     download_name=filehash + "_report.zip")


@register_scanner("ThreatProtection")
class CheckpointThreatProtection(FileScanProvider):
    """Checkpoint Threat Protection API implementation."""

    def __init__(self):
        """Initialize scanner (config will be set via configure())."""
        self.config = {}

    def configure(self, config: configparser.ConfigParser) -> None:
        """Configure Checkpoint scanner from config file.

        Stores all configuration internally in self.config.
        """
        section = "ThreatProtection"

        # Set defaults
        default_config = {
            "dump_messages": "no",
            "verify_cert": "yes",
            "wait_all_results": "no",
            "scan_duration": "240",
            "timeout": "5",
            "usercheck_api": "no"
        }

        for key, value in default_config.items():
            if not config.has_option(section, key):
                config.set(section, key, value)

        # Store scanner configuration internally
        self.config["dump"] = config.getboolean(section, "dump_messages")
        self.config["verify_cert"] = config.getboolean(section, "verify_cert")
        self.config["wait_all_results"] = config.getboolean(section, "wait_all_results")
        self.config["timeout"] = config.getint(section, "timeout")
        self.config["cloud_api"] = not config.getboolean(section, "usercheck_api")
        self.config["scan_duration"] = config.getint(section, "scan_duration")

        try:
            self.config["host"] = config.get(section, "host")

            if not self.config["cloud_api"]:
                self.config["key"] = config.get(section, "key")

            if self.config["verify_cert"]:
                with open("../gw-ca-certificate.pem", "r", encoding="utf-8"):
                    self.config["cert"] = "../gw-ca-certificate.pem"

            mime_types_file = os.path.join(os.path.dirname(__file__),
                                           "threat_protection_mime_types")
            with open(mime_types_file, "r", encoding="utf-8") as f:
                supported_types = [l.strip() for l in f
                                   if not l.strip().startswith("#")]
                self.config["supported_mime_types"] = supported_types
        except (configparser.NoSectionError, configparser.NoOptionError) as e:
            raise ValueError(f"Required config option missing: {e}") from e
        except (FileNotFoundError, IsADirectoryError) as e:
            raise ValueError(f"Certificate file not found: {e}") from e

        if ":" in self.config["host"] and self.config["cloud_api"]:
            print("Port given and cloud_api enabled. Please make sure you are"
                  " connecting to the desired port (usually 18194).")

    def get_vendor_name(self) -> str:
        """Return vendor name for Checkpoint Threat Protection."""
        return "Checkpoint"

    def get_supported_file_types(self) -> list:
        """Return list of supported MIME types."""
        return self.config.get("supported_mime_types", [])

    def get_analysis_duration(self) -> int:
        """Return expected analysis duration in seconds."""
        return self.config.get("scan_duration", 240)

    def query_file(self, hash_type, filehash):
        """Query scan results for a file by hash."""
        success, response = _make_file_query(hash_type, filehash)

        if not success:
            return response
        return _make_query_response(response)

    def upload_file(self, hash_type, filehash, filename, file_data):
        """Upload file for scanning via TPAPI."""
        data = {
            "file_orig_name": filename,
            hash_type: filehash,
            "features": ["te", "av"],
            "te_options": {
                "file_name": filename,
                "is_base64": True
            },
            "av": {}
        }

        if not self.config["cloud_api"]:
            data.update({
                "protocol_version": PROTOCOL_VERSION,
                "request_name": "UploadFile",
                "api_key": self.config["key"],
            })
            try:
                base64_data = base64.b64encode(file_data)
                data["file_enc_data"] = base64_data.decode('utf-8')
                file_data = None
            except (AttributeError, TypeError) as e:
                return shm.invalid_request(f"base64 encoding failed: {e}")


        success, response = _make_request(data, file_data)
        if not success:
            return response

        return _handle_upload_response(response)

    def get_reports(self, hash_type, filehash):
        """Get detailed scan reports for a file (Cloud API only).

        Args:
            hash_type: Hash type ('sha1' or 'sha256')
            filehash: File hash value

        Returns:
            Flask Response with report ZIP or error

        Raises:
            NotImplementedError: If not using Cloud API
        """
        # Cloud API check - raise NotImplementedError if not supported
        if not self.config.get("cloud_api", False):
            raise NotImplementedError("Reports require Cloud API")

        success, resp = _make_file_query(hash_type, filehash)

        if not success:
            return resp

        try:
            result = resp.json()
            r = TPResponse(result)
            images = r.get_te_images()
        except ValueError:
            return shm.internal_server_error("non-json response")
        except TPParseError as e:
            return e.shm_response

        if len(images) == 0:
            return shm.not_found()
        return _get_reports_for_te_images(images, filehash)
