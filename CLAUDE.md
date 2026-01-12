# CLAUDE.md - Claude Code Instructions

This repository uses Claude Code for automated security assessment and remediation.

## Project Context

This is a Java project that uses GitHub Actions with Claude Code to:
1. Perform automated security assessments on PR merge
2. Generate prioritized vulnerability reports in Gherkin format
3. Automatically fix top priority issues and create PRs

## Security Assessment Guidelines

When performing security assessments, focus on:

### OWASP Top 10 (2021)
- A01: Broken Access Control
- A02: Cryptographic Failures
- A03: Injection (SQL, Command, LDAP, XPath)
- A04: Insecure Design
- A05: Security Misconfiguration
- A06: Vulnerable and Outdated Components
- A07: Identification and Authentication Failures
- A08: Software and Data Integrity Failures
- A09: Security Logging and Monitoring Failures
- A10: Server-Side Request Forgery (SSRF)

### Java-Specific Concerns
- SQL Injection via JDBC/JPA
- Command Injection via Runtime.exec()
- Deserialization vulnerabilities
- XXE in XML parsers
- Path Traversal in file operations
- Insecure random number generation
- Weak cryptographic algorithms
- Hardcoded credentials/secrets
- Improper exception handling exposing internals

## Remediation Guidelines

When fixing security issues:

1. **Prioritize by severity**: CRITICAL > HIGH > MEDIUM > LOW
2. **Limit scope**: Fix only 2-3 issues per PR to ensure quality review
3. **Minimal changes**: Make the smallest change that fixes the issue
4. **Preserve functionality**: Don't break existing features
5. **Add comments**: Explain non-obvious security fixes
6. **Follow patterns**: Match existing code style

### Common Fix Patterns

```java
// SQL Injection - Use PreparedStatement
// BAD:
String query = "SELECT * FROM users WHERE id = " + userId;
// GOOD:
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
ps.setString(1, userId);

// Command Injection - Avoid Runtime.exec with user input
// BAD:
Runtime.getRuntime().exec("ls " + userInput);
// GOOD:
ProcessBuilder pb = new ProcessBuilder("ls", sanitizedInput);

// Path Traversal - Validate and canonicalize paths
// BAD:
new File(baseDir + userInput);
// GOOD:
Path resolved = Paths.get(baseDir).resolve(userInput).normalize();
if (!resolved.startsWith(baseDir)) throw new SecurityException("Path traversal attempt");
```

## Output Formats

### Gherkin Report Format
```gherkin
Feature: Security Assessment Report
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository
    Given the file "src/main/java/UserRepository.java" at line 45
    And the vulnerability type is "SQL Injection"
    When the code "query = SELECT * FROM users WHERE id = " + id"
    Then the risk is "Allows attackers to execute arbitrary SQL"
    And the recommended fix is "Use PreparedStatement with parameterized queries"
```

### JSON Summary Format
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
