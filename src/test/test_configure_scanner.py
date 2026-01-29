"""Tests for scanner configure() method."""
import configparser
import io
from unittest.mock import patch, mock_open
from scanners.threat_prevention import CheckpointThreatPrevention


def test_configure_basic():
    """Test basic configuration."""
    config = configparser.ConfigParser()
    config.add_section("ThreatPrevention")
    config.set("ThreatPrevention", "host", "test.example.com")

    scanner = CheckpointThreatPrevention()

    with patch("builtins.open", side_effect=FileNotFoundError("threat_prevention_mime_types")):
        try:
            scanner.configure(config)
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "Certificate file not found" in str(e)


def test_configure_with_key():
    """Test configuration with UserCheck API key."""
    config = configparser.ConfigParser()
    config.add_section("ThreatPrevention")
    config.set("ThreatPrevention", "host", "test.example.com")
    config.set("ThreatPrevention", "usercheck_api", "yes")
    config.set("ThreatPrevention", "key", "test_key")
    config.set("ThreatPrevention", "verify_cert", "no")

    scanner = CheckpointThreatPrevention()

    mime_types_content = "application/zip\n# comment\n"
    with patch("builtins.open", mock_open(read_data=mime_types_content)):
        scanner.configure(config)
        # Check scanner has all necessary values via public methods
        assert scanner.get_supported_file_types() == ["application/zip"]
        assert scanner.get_analysis_duration() == 240  # default value


def test_configure_port_warning():
    """Test configuration warning with port and cloud API."""
    config = configparser.ConfigParser()
    config.add_section("ThreatPrevention")
    config.set("ThreatPrevention", "host", "test.example.com:8080")
    config.set("ThreatPrevention", "usercheck_api", "no")
    config.set("ThreatPrevention", "verify_cert", "no")

    scanner = CheckpointThreatPrevention()

    mime_types_content = "application/zip\n"
    with patch("builtins.open", mock_open(read_data=mime_types_content)):
        with patch("builtins.print") as mock_print:
            scanner.configure(config)
            mock_print.assert_called()
            assert "Port given and cloud_api enabled" in str(mock_print.call_args)


if __name__ == '__main__':
    test_configure_basic()
    test_configure_with_key()
    test_configure_port_warning()
    print("All configure tests passed!")
