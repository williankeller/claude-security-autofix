# Claude Code Security Assessment & Remediation

Automated security assessment and remediation workflow using Claude Code and GitHub Actions.

## Overview

This repository contains a GitHub Actions workflow that creates a continuous security improvement loop:

```
PR Merged to main
       ↓
┌──────────────────────┐
│ Security Assessment  │ ← Claude Code analyzes codebase
│ (Gherkin Report)     │
└──────────────────────┘
       ↓
┌──────────────────────┐
│ Remediation          │ ← Claude Code fixes top 2-3 issues
│ (Create PR)          │
└──────────────────────┘
       ↓
Tech Lead Reviews PR → Approves/Merges → Loop continues
```

## Features

- **Automated Security Scanning**: Comprehensive Java security assessment on every PR merge
- **Prioritized Reports**: Issues categorized as CRITICAL, HIGH, MEDIUM, LOW
- **Gherkin Format Output**: Human-readable test scenarios for each vulnerability
- **Automated Fixes**: Claude Code fixes top priority issues automatically
- **PR-based Workflow**: All changes go through PR review process
- **Continuous Loop**: Merging a fix triggers the next assessment cycle

## Setup

### 1. Add Anthropic API Key

Add your Anthropic API key as a repository secret:

1. Go to **Settings** → **Secrets and variables** → **Actions**
2. Click **New repository secret**
3. Name: `ANTHROPIC_API_KEY`
4. Value: Your Anthropic API key

### 2. Configure Permissions

The workflow needs permission to create branches and PRs. Ensure:

1. Go to **Settings** → **Actions** → **General**
2. Under "Workflow permissions", select **Read and write permissions**
3. Check **Allow GitHub Actions to create and approve pull requests**

### 3. Add Your Source Code

Add your Java source code to this repository. The workflow will analyze whatever code exists in the repo.

## Usage

### Automatic Trigger

The workflow runs automatically when:
- A PR is merged to `main` branch

### Manual Trigger

You can also run it manually:
1. Go to **Actions** tab
2. Select **Security Assessment & Remediation**
3. Click **Run workflow**

## Workflow Jobs

### 1. Security Assessment

- Scans the entire codebase for security vulnerabilities
- Focuses on OWASP Top 10 and Java-specific issues
- Outputs a Gherkin feature file with all findings
- Creates a JSON summary with issue counts

**Output Files:**
- `security-report.feature` - Full Gherkin report
- `security-summary.json` - Summary with top 3 issues

### 2. Remediation

- Reads the assessment report
- Fixes the top 2-3 highest priority issues
- Creates a new branch
- Commits changes with detailed fix documentation
- Opens a PR targeting `main`

## Report Format

### Gherkin Output

```gherkin
Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository
    Given the file "src/main/java/UserRepository.java" at line 45
    And the vulnerability type is "SQL Injection"
    When the code "query = SELECT * FROM users WHERE id = " + id"
    Then the risk is "Allows attackers to execute arbitrary SQL"
    And the recommended fix is "Use PreparedStatement with parameterized queries"
```

### JSON Summary

```json
{
  "total_issues": 5,
  "critical": 1,
  "high": 2,
  "medium": 1,
  "low": 1,
  "top_3_issues": [
    {"title": "SQL Injection", "file": "UserRepository.java", "line": 45, "priority": "CRITICAL"}
  ]
}
```

## Customization

### Modify Assessment Focus

Edit the prompt in `.github/workflows/security-assessment-remediation.yml` to:
- Add language-specific checks
- Include custom security rules
- Change output format

### Change Number of Fixes per PR

In the remediation job prompt, change:
```
Your task is to FIX THE TOP 2-3 HIGHEST PRIORITY ISSUES
```

### Change Trigger Branch

Modify the workflow trigger:
```yaml
on:
  pull_request:
    types: [closed]
    branches: [develop]  # Change from main to develop
```

## Future: Jira Integration

The Gherkin output is designed for easy Jira integration. Future enhancements could:
- Parse `security-summary.json` and create Jira tickets
- Link PRs to Jira issues
- Track remediation progress in Jira dashboard

## File Structure

```
.
├── .github/
│   └── workflows/
│       └── security-assessment-remediation.yml
├── CLAUDE.md          # Instructions for Claude Code
└── README.md          # This file
```

## Troubleshooting

### Workflow doesn't trigger
- Ensure PR was **merged**, not just closed
- Check that the target branch is `main`

### No issues found
- The codebase may be secure
- Try running manually with debug logging

### Remediation PR not created
- Check workflow permissions (write access needed)
- Ensure `ANTHROPIC_API_KEY` secret is set

## License

MIT
