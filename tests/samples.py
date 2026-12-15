"""Trimmed examples of each tool's JSON report, used by the tests."""

GITLEAKS = [
    {
        "Description": "Stripe Access Token",
        "StartLine": 3,
        "EndLine": 3,
        "File": "config/settings.py",
        "RuleID": "stripe-access-token",
        "Match": "REDACTED",
        "Secret": "REDACTED",
        "Commit": "a1b2c3d4e5f6a7b8",
        "Fingerprint": "a1b2c3d4:config/settings.py:stripe-access-token:3",
    }
]

SEMGREP = {
    "results": [
        {
            "check_id": "python.django.security.injection.sql.sql-injection-using-raw.sql-injection-using-raw",
            "path": "app/views.py",
            "start": {"line": 42, "col": 5},
            "end": {"line": 42, "col": 60},
            "extra": {
                "message": "User input flows into a raw SQL query. Use parameterized queries instead.",
                "severity": "ERROR",
                "metadata": {
                    "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"],
                    "owasp": ["A03:2021 - Injection", "A05:2025 - Injection"],
                },
            },
        },
        {
            "check_id": "generic.secrets.security.detected-generic-api-key.detected-generic-api-key",
            "path": "./config/settings.py",
            "start": {"line": 3},
            "extra": {"message": "Generic API Key detected", "severity": "WARNING", "metadata": {}},
        },
        {
            "check_id": "python.flask.security.audit.debug-enabled.debug-enabled",
            "path": "app/main.py",
            "start": {"line": 51},
            "extra": {
                "message": "Detected Flask app with debug=True.",
                "severity": "WARNING",
                "metadata": {"owasp": "A06:2017 - Security Misconfiguration"},
            },
        },
    ],
    "errors": [],
}

TRIVY = {
    "Results": [
        {
            "Target": "Dockerfile",
            "Class": "config",
            "Type": "dockerfile",
            "Misconfigurations": [
                {
                    "ID": "DS002",
                    "AVDID": "AVD-DS-0002",
                    "Title": "Image user should not be 'root'",
                    "Message": "Specify at least 1 USER command in Dockerfile with non-root user as argument",
                    "Severity": "HIGH",
                    "Status": "FAIL",
                    "CauseMetadata": {"StartLine": 1},
                },
                {"ID": "DS001", "Title": "ok", "Severity": "LOW", "Status": "PASS"},
            ],
        },
        {
            "Target": "config/settings.py",
            "Class": "secret",
            "Secrets": [
                {
                    "RuleID": "stripe-secret-token",
                    "Title": "Stripe Secret Key",
                    "Severity": "CRITICAL",
                    "StartLine": 3,
                    "Match": "STRIPE_KEY = '****************'",
                }
            ],
        },
    ]
}

OSV = {
    "results": [
        {
            "source": {"path": "requirements.txt", "type": "lockfile"},
            "packages": [
                {
                    "package": {"name": "django", "version": "3.2.0", "ecosystem": "PyPI"},
                    "vulnerabilities": [
                        {
                            "id": "GHSA-xxxx-yyyy-zzzz",
                            "aliases": ["CVE-2023-12345"],
                            "summary": "SQL injection in QuerySet.annotate. Details follow.",
                            "affected": [
                                {
                                    "package": {"name": "django", "ecosystem": "PyPI"},
                                    "ranges": [
                                        {"type": "ECOSYSTEM", "events": [{"introduced": "3.2"}, {"fixed": "3.2.20"}]},
                                        {"type": "GIT", "repo": "https://github.com/django/django",
                                         "events": [{"introduced": "0"},
                                                    {"fixed": "f0e1d2c3b4a5968778695a4b3c2d1e0f9a8b7c6d"}]},
                                    ],
                                }
                            ],
                            "database_specific": {"cwe_ids": ["CWE-89"], "severity": "HIGH"},
                        }
                    ],
                    "groups": [
                        {"ids": ["GHSA-xxxx-yyyy-zzzz"], "aliases": ["CVE-2023-12345", "GHSA-xxxx-yyyy-zzzz"],
                         "max_severity": "9.1"}
                    ],
                }
            ],
        }
    ]
}
