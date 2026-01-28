"""SHM API endpoint implementations for file scanning and status queries."""

from datetime import datetime, timezone
from flask import Blueprint, current_app, request, make_response
from dateutil.relativedelta import relativedelta

import util
from shm_response import invalid_request

def _verify_hash_type(request_in, filehash):
    """Verify hash type header matches filehash length.

    Returns:
        Hash type string if valid, None otherwise.
    """

    if "X-Filehash-Type" in request_in.headers:
        hash_type = request_in.headers["X-Filehash-Type"]

        hash_to_len = { "sha256" : 64, "sha512" : 128, "sha1" : 40 }
        if not hash_type in hash_to_len or \
           len(filehash) != hash_to_len[hash_type]:
            return None

        return hash_type

    return None

# SHM API endpoints
shm_api = Blueprint("shm_api", __name__)

@shm_api.get("/file/<filehash>")
@util.debug
def get_file(filehash):
    """Query scan results for a file by hash."""
    hash_type = _verify_hash_type(request, filehash)
    if not hash_type:
        return invalid_request("unsupported or invalid hash type")

    return current_app.scanner.query_file(hash_type, filehash)


@shm_api.put("/file/<filehash>")
@util.debug
def put_file(filehash):
    """Upload a file for scanning."""
    if not "filename" in request.args:
        return invalid_request("filename missing")

    filename = request.args["filename"]

    hash_type = _verify_hash_type(request, filehash)
    if not hash_type:
        return invalid_request("unsupported or invalid hash type")

    return current_app.scanner.upload_file(hash_type, filehash, filename, request.data)


@shm_api.get("/completed")
@util.debug
def get_completed():
    """Return completed tasks (currently always empty)."""
    now = datetime.now(timezone.utc)
    now_str = now.strftime("%Y-%m-%d %H:%M:%S")

    response_json = {
        "tasks": [],
        "more_results_available": 0,
        "before": now_str,
        "after": now_str
    }
    return response_json


@shm_api.get("/info")
@util.debug
def get_info():
    """Return gateway information and capabilities."""
    now = datetime.now(timezone.utc)
    now_str = now.strftime("%Y-%m-%d %H:%M:%S")
    lic_expiry = now + relativedelta(years=1)
    lic_expiry_str = lic_expiry.strftime("%Y-%m-%d %H:%M:%S")

    response = {
        "supported-file-types": current_app.scanner.get_supported_file_types(),
        "supported-file-hashes": [
            "MD5",
            "SHA-1",
            "SHA-256"
        ],
        "vendor-name": current_app.scanner.get_vendor_name(),
        "supported-file-size": 15*1024*1024,
        "analysis-duration": current_app.scanner.get_analysis_duration(),
        "license-expiration": lic_expiry_str,
        "submission-count": 0,
        "submission-limit": 100000000,
        "submission-reset-time": now_str
    }
    return response

@shm_api.get("/report/<filehash>")
def get_report(filehash):
    """Download detailed scan reports for a file (if supported by scanner)."""
    if len(filehash) == 40:
        hash_type = "sha1"
    elif len(filehash) == 64:
        hash_type = "sha256"
    else:
        return make_response("only sha-256 or sha-1 supported for reports", 400)

    try:
        return current_app.scanner.get_reports(hash_type, filehash)
    except NotImplementedError:
        return make_response("Report endpoint not supported by this scanner", 404)
