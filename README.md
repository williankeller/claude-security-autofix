# claude-security-autofix

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A GitHub Actions workflow in which Claude Code scans a Java codebase for vulnerabilities after every merge, fixes the top issues, checks that the fixes compile, and opens a PR for human review.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/loop-dark.svg">
    <img alt="The loop: PR merged, Claude scans for OWASP Top 10 issues, fixes the top 3, mvn compile gate passes, a PR opens for human review, and merging that PR starts the next cycle" src="docs/images/loop-light.svg" width="100%">
  </picture>
</p>

> [!WARNING]
> The Java code in `src/` is **intentionally vulnerable** (SQL injection, XXE, weak crypto, hardcoded credentials, and more), so the workflow has something to find and fix. It is demo code: never deploy it or copy it into a real project.

> [!NOTE]
> This is a community project and is not affiliated with or endorsed by Anthropic. It uses the official [`anthropics/claude-code-action`](https://github.com/anthropics/claude-code-action).

**[→ Install it in your own repo](#install-it-in-your-own-repo)** in five steps: copy one workflow file, add a secret, set permissions, adapt paths, run.

## What it produces

Here's a real fix from [PR #11](https://github.com/williankeller/claude-security-autofix/pull/11), which the workflow opened by itself after a merge. Claude found SQL injection in `AuthService.authenticate()` and replaced the string-built query with a `PreparedStatement`:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/pr11-diff-dark.png">
  <img alt="Diff from PR #11: string-concatenated SQL query in AuthService replaced with a PreparedStatement and setString parameters" src="docs/images/pr11-diff-light.png" width="100%">
</picture>

The same PR also fixed command injection in `CommandService` and insecure deserialization in `SerializationService`, and included a `FIXES_APPLIED.md` with before/after code for each fix.

## Features

- **Automated Security Scanning**: Java security assessment on every PR merge
- **Prioritized Reports**: Issues in Gherkin format, categorized as CRITICAL/HIGH/MEDIUM/LOW
- **Automated Code Fixes**: Claude Code edits source files to fix vulnerabilities
- **Compile Gate**: Fixes must pass `mvn compile` before a PR is opened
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

## Install it in your own repo

The workflow is one file. You copy it into your repository, give it an API key and the right permissions, and point it at your code. Everything below can be done from your repo's root with the [GitHub CLI](https://cli.github.com/); the web UI steps are listed too.

### 1. Copy the workflow file

```bash
mkdir -p .github/workflows
curl -fsSL -o .github/workflows/security-assessment-remediation.yml   https://raw.githubusercontent.com/williankeller/claude-security-autofix/main/.github/workflows/security-assessment-remediation.yml
```

Optionally copy [`CLAUDE.md`](CLAUDE.md) as well. It gives Claude the fix patterns it uses (PreparedStatement, ProcessBuilder allowlists, and so on). Trim it to fit your project.

### 2. Add your Anthropic API key as a secret

```bash
gh secret set ANTHROPIC_API_KEY   # paste your key when prompted
```

Or in the web UI: **Settings → Secrets and variables → Actions → New repository secret**, name `ANTHROPIC_API_KEY`. Get a key from the [Anthropic Console](https://console.anthropic.com/).

### 3. Let Actions push branches and open PRs

```bash
gh api -X PUT "repos/{owner}/{repo}/actions/permissions/workflow"   -f default_workflow_permissions=write -F can_approve_pull_request_reviews=true
```

Or in the web UI: **Settings → Actions → General → Workflow permissions**, select **Read and write permissions** and check **Allow GitHub Actions to create and approve pull requests**. In an organization, these settings may be locked at the org level, and an admin has to allow them.

### 4. Adapt it to your project

The workflow is set up for this demo's Maven project. Check these lines in the workflow file:

| What | Where in the workflow | Change it to |
|---|---|---|
| Source path | Remediation prompt: `src/main/java/com/example/` | Your source folder |
| Files to commit | `git add src/` in **Commit fixes to a branch** | Your source folder |
| Java version | `java-version: '11'` in **Set up Java** | Your project's version |
| Compile gate | `mvn -B -q compile` | Your build command, e.g. `./gradlew compileJava` |
| Default branch | `branches: [main]`, `--base main`, `origin/main` | Your default branch, if it isn't `main` |

The assessment prompt is written for Java. For another language, change the focus list in both prompts and replace **Set up Java** and the compile gate with that language's setup and build steps.

### 5. Run it once

```bash
git add .github/workflows/security-assessment-remediation.yml CLAUDE.md
git commit -m "ci: add Claude security autofix workflow"
git push
gh workflow run security-assessment-remediation.yml
```

The run uploads the report as an artifact, shows a summary on the run page, and, if it fixed something that compiles, opens a PR on a `claude/security-autofix-<run_id>` branch. After that, it runs again each time a PR is merged into your default branch.

> [!TIP]
> Each run calls the Claude API twice (assessment and remediation), and those calls are billed to your key. If you'd rather run it on demand only, delete the `pull_request:` trigger and keep `workflow_dispatch`.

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
- Runs `mvn compile` and stops if the fixes don't build
- Commits to a `claude/security-autofix-<run_id>` branch and opens a PR targeting `main`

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

The workflow uses `anthropics/claude-code-action@v1`:

```yaml
jobs:
  remediation:
    runs-on: ubuntu-latest
    timeout-minutes: 30          # job-level; replaces the old timeout_minutes input
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          prompt: |              # replaces direct_prompt; a prompt means automation mode
            # Your prompt here
          claude_args: |         # CLI flags replace allowed_tools / max_turns / model
            --allowedTools "Read,Glob,Grep,Edit,Write"
            --max-turns 40
```

Migrating from `@beta`: `direct_prompt` is now `prompt`. `timeout_minutes` moves to the job's `timeout-minutes`. `allowed_tools`, `max_turns` and `model` move into `claude_args`. `mode` is gone (the action detects it). See the [migration guide](https://github.com/anthropics/claude-code-action/blob/main/docs/migration-guide.md).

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
├── LICENSE                # MIT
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
- Make sure you are on `@v1` and use `prompt` (`direct_prompt` was removed from `@beta`)
- Don't set `mode`; the action detects it automatically
- Check that `claude_args` allows the tools you need (e.g. `--allowedTools "Edit,Write"`)

### Compile gate fails
- Claude's fix didn't build. Read the `Verify fixes compile` step log. No PR is opened, so nothing broken reaches `main`

### Push authentication fails
- Set remote URL with token: `https://x-access-token:${GITHUB_TOKEN}@github.com/...`
- Ensure workflow has `contents: write` permission

### PR creation fails
- Enable "Allow GitHub Actions to create and approve pull requests" in Settings
- Ensure workflow has `pull-requests: write` permission

### No commits between branches
- Claude made no edits under `src/`. Check the remediation step log and the downloaded assessment report

## Security considerations

The agent reads repository code while it has write access, so a malicious comment or string in the code could try to steer it (prompt injection). This workflow limits that risk in three ways: tools are restricted through `--allowedTools`, it triggers only on merged PRs (not `pull_request_target`), and every fix goes through a PR that a human must review. Don't enable auto-merge on these PRs.

## License

[MIT](LICENSE)
