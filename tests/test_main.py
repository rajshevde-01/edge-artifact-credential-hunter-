import pytest
from unittest.mock import patch, mock_open
from src.core import ForensicEngine

def test_zyxel_detection():
    config = {"thresholds": {"known_malicious_users": ["zyfuser"]}}
    engine = ForensicEngine(config)
    
    mock_log = "Jan 10 10:00:00 appliance sshd[123]: Accepted password for zyfuser from 1.2.3.4"
    
    with patch("builtins.open", mock_open(read_data=mock_log)):
        with patch("os.path.exists", return_value=True):
            findings = engine.scan_logs("/fake/path")
            assert len(findings) == 1
            assert findings[0]['cve'] == "CVE-2020-29583"

def test_webroot_detection():
    config = {"thresholds": {"suspicious_extensions": [".jsp"]}}
    engine = ForensicEngine(config)
    
    with patch("os.walk") as mock_walk:
        mock_walk.return_value = [
            ('/opt/webapps', ('WEB-INF',), ('cmd.jsp', 'index.html'))
        ]
        with patch("os.path.exists", return_value=True):
            with patch("os.stat") as mock_stat:
                mock_stat.return_value.st_size = 1024
                findings = engine.scan_webroot("/opt/webapps")
                assert len(findings) == 1
                assert "cmd.jsp" in findings[0]['detail']