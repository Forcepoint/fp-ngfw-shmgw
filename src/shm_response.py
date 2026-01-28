"""SHM API response builders for standard HTTP responses and scan results."""

from flask import make_response

# SHM severity to FFP policy values
FFP_REPUTATION_TRUSTWORTHY = 0
FFP_REPUTATION_LOW_RISK = 3
FFP_REPUTATION_MEDIUM_RISK = 7
FFP_REPUTATION_HIGH_RISK = 9
FFP_REPUTATION_MALICIOUS = 10

def service_unavailable():
    """Return 503 Service Unavailable response."""
    response_json = { "message": "Service is temporarily unavailable" }
    return make_response(response_json, 503)

def invalid_request(msg="Request is invalid or malformed"):
    """Return 400 Bad Request response with custom message."""
    response_json = { "message": "Invalid request: " + msg }
    return make_response(response_json, 400)

def internal_server_error(msg=""):
    """Return 500 Internal Server Error response with custom message."""
    response_json = { "message": "Internal server error: " + msg }
    return make_response(response_json, 500)

def not_found():
    """Return 404 Not Found response with static token header."""
    response_json = { "message": "There is no report for this file" }
    response = make_response(response_json, 404)
    response.headers["X-Put-Token"] = "static-token"
    return response

def pending():
    """Return 204 No Content response for pending scans."""
    response_json = { "message": "The file has not been scanned yet" }
    return  make_response(response_json, 204)

def unsupported():
    """Return 406 Not Acceptable response for unsupported file types."""
    response_json = { "message": "This file type is not supported" }
    return make_response(response_json, 406)

def file_uploaded():
    """Return 202 Accepted response for successful file upload."""
    response_json = { "message": "File has been accepted for processing" }
    return make_response(response_json, 202)

def submission_limit_exceeded():
    """Return 429 Too Many Requests response for rate limiting."""
    response_json = { "message": "File submission limit exceeded" }
    return make_response(response_json, 429)

def forbidden():
    """Return 403 Forbidden response for permission denied."""
    response_json = { "message": "Permission denied" }
    return make_response(response_json, 403)


def benign(rationale):
    """Create benign scan result with zero severity."""
    return { "severity": 0,
             "analysis_assessment": "no-threat",
             "rationale": [ rationale ]}

def malicious(severity, rationale):
    """Create malicious scan result with given severity level."""
    return { "severity": severity,
             "analysis_assessment": "Malicious",
             "rationale": [ rationale ]}
