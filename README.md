# Claude Code Security Assessment & Remediation

Automated security assessment and remediation workflow using Claude Code and GitHub Actions. This project demonstrates a continuous security improvement loop that scans code for vulnerabilities and automatically fixes them.

## Overview

This workflow creates a continuous security improvement loop:

```
PR Merged to main
       ↓
┌──────────────────────────────┐
│  Security Assessment         │ ← Claude Code scans codebase
│  (Gherkin Report + JSON)     │   for OWASP Top 10 vulnerabilities
└──────────────────────────────┘
       ↓
┌──────────────────────────────┐
│  Automated Remediation       │ ← Claude Code fixes top 2-3 issues
│  (Edit source files)         │   using Edit tool
└──────────────────────────────┘
       ↓
┌──────────────────────────────┐
│  Create Pull Request         │ ← New PR with security fixes
│  (FIXES_APPLIED.md)          │   and detailed documentation
└──────────────────────────────┘
       ↓
Tech Lead Reviews PR → Approves/Merges → Loop continues
```

## Features

- **Automated Security Scanning**: Java security assessment on every PR merge
- **Prioritized Reports**: Issues in Gherkin format, categorized as CRITICAL/HIGH/MEDIUM/LOW
- **Automated Code Fixes**: Claude Code edits source files to fix vulnerabilities
- **Detailed Documentation**: Each fix documented with before/after code examples
- **PR-based Workflow**: All changes go through PR review
- **Continuous Loop**: Merging fixes triggers the next assessment cycle

## What Gets Fixed

The workflow can automatically fix common Java vulnerabilities:

| Vulnerability | Fix Applied |
|--------------|-------------|
| SQL Injection | PreparedStatement with parameterized queries |
| Command Injection | ProcessBuilder with command whitelisting |
| Insecure Deserialization | Class type validation whitelist |
| Weak Cryptography | Replace MD5/SHA1 with SHA-256+ |
| Hardcoded Credentials | Environment variable references |
| XSS | Input sanitization and encoding |

## Setup

### 1. Add Anthropic API Key

Add your Anthropic API key as a repository secret:

1. Go to **Settings** → **Secrets and variables** → **Actions**
2. Click **New repository secret**
3. Name: `ANTHROPIC_API_KEY`
4. Value: Your Anthropic API key

### 2. Configure Permissions

1. Go to **Settings** → **Actions** → **General**
2. Under "Workflow permissions":
   - Select **Read and write permissions**
   - Check **Allow GitHub Actions to create and approve pull requests**

### 3. Add Your Source Code

Add your Java source code to this repository. The workflow will analyze whatever code exists in the repo.

## Usage

### Automatic Trigger

The workflow runs automatically when:
- A PR is merged to `main` branch

### Manual Trigger

1. Go to **Actions** tab
2. Select **Security Assessment & Remediation**
3. Click **Run workflow**
4. Select `main` branch
5. Click green **Run workflow**

## Workflow Jobs

### 1. Security Assessment

- Scans the entire codebase for security vulnerabilities
- Focuses on OWASP Top 10 and Java-specific issues
- Creates Gherkin feature file with all findings
- Creates JSON summary with prioritized issues

**Output Files:**
- `security-report.feature` - Full Gherkin report
- `security-summary.json` - Summary with top issues

### 2. Remediation

- Reads the assessment report
- Fixes the top 2-3 highest priority issues
- Edits actual Java source files (not just descriptions)
- Creates `FIXES_APPLIED.md` with detailed documentation
- Opens a PR targeting `main`

## Report Formats

### Gherkin Output

```gherkin
Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  @critical @cwe-89
  Scenario: SQL Injection in AuthService.authenticate
    Given the file "src/main/java/com/example/service/AuthService.java" at line 19
    And the vulnerability type is "SQL Injection"
    When the code uses string concatenation in SQL query
    Then the risk is "Authentication bypass, data breach"
    And the recommended fix is "Use PreparedStatement with parameterized queries"
```

### JSON Summary

```json
{
  "total_issues": 15,
  "critical": 3,
  "high": 5,
  "medium": 4,
  "low": 3,
  "top_3_issues": [
    {"title": "SQL Injection", "file": "AuthService.java", "line": 19, "priority": "CRITICAL"},
    {"title": "Command Injection", "file": "CommandService.java", "line": 9, "priority": "CRITICAL"},
    {"title": "Insecure Deserialization", "file": "SerializationService.java", "line": 9, "priority": "CRITICAL"}
  ]
}
```

## Action Configuration

The workflow uses `anthropics/claude-code-action@beta` with these key parameters:

```yaml
- uses: anthropics/claude-code-action@beta
  with:
    anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
    direct_prompt: |
      # Your prompt here
    timeout_minutes: 30
```

**Important**: Use `direct_prompt` (not `prompt`) for workflow_dispatch and non-PR-comment triggers.

## File Structure

```
.
├── .github/
│   └── workflows/
│       └── security-assessment-remediation.yml
├── src/
│   └── main/java/com/example/
│       ├── controller/
│       ├── model/
│       ├── repository/
│       ├── service/
│       └── util/
├── CLAUDE.md              # Instructions for Claude Code
├── FIXES_APPLIED.md       # Auto-generated fix documentation
├── pom.xml                # Maven configuration
└── README.md              # This file
```

## Next Steps / Future Enhancements

### Jira Integration
The Gherkin output is designed for easy Jira integration:
- Parse `security-summary.json` and create Jira tickets automatically
- Link PRs to Jira issues
- Track remediation progress in Jira dashboard

### Expanded Coverage
- Add support for other languages (Python, JavaScript, Go)
- Integrate with SAST tools (SonarQube, Checkmarx)
- Add dependency vulnerability scanning (OWASP Dependency-Check)

### Enhanced Reporting
- Generate HTML reports with charts and trends
- Email notifications for critical findings
- Slack/Teams integration for alerts

### CI/CD Integration
- Block merges if critical vulnerabilities found
- Require security approval for high-risk changes
- Track security debt over time

## Troubleshooting

### Workflow doesn't trigger
- Ensure PR was **merged**, not just closed
- Check that the target branch is `main`

### Claude doesn't write files
- Use `direct_prompt` instead of `prompt`
- The action auto-detects mode, don't set `mode: agent`

### Push authentication fails
- Set remote URL with token: `https://x-access-token:${GITHUB_TOKEN}@github.com/...`
- Ensure workflow has `contents: write` permission

### PR creation fails
- Enable "Allow GitHub Actions to create and approve pull requests" in Settings
- Ensure workflow has `pull-requests: write` permission

### No commits between branches
- Don't create your own branch before Claude runs
- Let Claude Code Action manage its own branch
- Detect the current branch after Claude runs

## License

MIT
