# CLAUDE.md - Instructions for Claude Code

This file provides context and instructions for Claude Code when running security assessments and remediation on this Java codebase.

## Project Overview

This is a Java project that uses GitHub Actions with Claude Code to:
1. Perform automated security assessments on PR merge
2. Generate prioritized vulnerability reports in Gherkin format
3. Automatically fix top priority issues using the Edit tool
4. Create PRs with detailed fix documentation

## Directory Structure

```
src/main/java/com/example/
├── controller/       # HTTP request handlers (XSS, CSRF vulnerabilities)
├── model/            # Data models (sensitive data exposure)
├── repository/       # Database access (SQL injection)
├── service/          # Business logic (command injection, auth issues)
└── util/             # Utilities (crypto, config, validation)
```

## Security Assessment Guidelines

When performing security assessments, scan for:

### OWASP Top 10 (2021)
- **A01: Broken Access Control** - Missing authorization checks
- **A02: Cryptographic Failures** - Weak algorithms, hardcoded keys
- **A03: Injection** - SQL, Command, LDAP, XPath, XSS
- **A04: Insecure Design** - Missing security controls
- **A05: Security Misconfiguration** - Default credentials, verbose errors
- **A06: Vulnerable Components** - Outdated dependencies
- **A07: Auth Failures** - Weak passwords, session issues
- **A08: Data Integrity Failures** - Insecure deserialization
- **A09: Logging Failures** - Missing audit trails
- **A10: SSRF** - Unvalidated URLs

### Java-Specific Vulnerabilities
| Vulnerability | Where to Look | CWE |
|--------------|---------------|-----|
| SQL Injection | `*Repository.java`, `*Service.java` | CWE-89 |
| Command Injection | `Runtime.exec()`, `ProcessBuilder` | CWE-78 |
| Deserialization | `ObjectInputStream`, `readObject()` | CWE-502 |
| XXE | `DocumentBuilder`, XML parsers | CWE-611 |
| Path Traversal | `new File()`, `Paths.get()` | CWE-22 |
| Weak Crypto | `MD5`, `SHA1`, `DES`, `ECB mode` | CWE-327 |
| Hardcoded Secrets | `static final String` with passwords/keys | CWE-798 |
| XSS | Servlet responses, JSP output | CWE-79 |

## Remediation Guidelines

When fixing vulnerabilities, follow these rules:

### General Rules
1. **Fix only 2-3 issues per run** - Quality over quantity
2. **Edit actual source files** - Use the Edit tool on files in `src/main/java/`
3. **Don't create output.txt** - Edit Java files directly
4. **Preserve functionality** - Don't break existing features
5. **Follow existing code style** - Match patterns in the codebase

### Fix Patterns by Vulnerability Type

#### SQL Injection (CWE-89)
```java
// BAD - String concatenation
String query = "SELECT * FROM users WHERE id = '" + userId + "'";
Statement stmt = conn.createStatement();
ResultSet rs = stmt.executeQuery(query);

// GOOD - PreparedStatement
String query = "SELECT * FROM users WHERE id = ?";
PreparedStatement stmt = conn.prepareStatement(query);
stmt.setString(1, userId);
ResultSet rs = stmt.executeQuery();
```

#### Command Injection (CWE-78)
```java
// BAD - Direct execution
Runtime.getRuntime().exec(userInput);

// GOOD - Whitelist + ProcessBuilder
String[] allowedCommands = {"ls", "pwd", "date"};
if (!Arrays.asList(allowedCommands).contains(baseCommand)) {
    throw new SecurityException("Command not allowed");
}
ProcessBuilder pb = new ProcessBuilder(args);
Process p = pb.start();
```

#### Insecure Deserialization (CWE-502)
```java
// BAD - Unrestricted deserialization
ObjectInputStream ois = new ObjectInputStream(input);
return ois.readObject();

// GOOD - Type validation
private static final Set<String> ALLOWED = Set.of("java.lang.String", "com.example.model.User");

class ValidatingOIS extends ObjectInputStream {
    protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
        if (!ALLOWED.contains(desc.getName())) {
            throw new SecurityException("Class not allowed: " + desc.getName());
        }
        return super.resolveClass(desc);
    }
}
```

#### Path Traversal (CWE-22)
```java
// BAD - No validation
new File(baseDir + "/" + userInput);

// GOOD - Canonicalize and validate
Path resolved = Paths.get(baseDir).resolve(userInput).normalize();
if (!resolved.startsWith(Paths.get(baseDir))) {
    throw new SecurityException("Path traversal attempt");
}
```

#### Weak Cryptography (CWE-327)
```java
// BAD - MD5/SHA1
MessageDigest md = MessageDigest.getInstance("MD5");

// GOOD - SHA-256 or stronger
MessageDigest md = MessageDigest.getInstance("SHA-256");

// BAD - ECB mode
Cipher.getInstance("AES/ECB/PKCS5Padding");

// GOOD - GCM mode
Cipher.getInstance("AES/GCM/NoPadding");
```

#### Hardcoded Credentials (CWE-798)
```java
// BAD - Hardcoded
private static final String DB_PASS = "password123";

// GOOD - Environment variable
private static final String DB_PASS = System.getenv("DB_PASSWORD");
```

## Output Formats

### Gherkin Report (security-report.feature)
```gherkin
Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  @critical @cwe-89
  Scenario: SQL Injection in UserRepository.findById
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 18
    And the vulnerability type is "SQL Injection"
    When the code "String query = \"SELECT * FROM users WHERE id = '\" + userId + \"'\""
    Then the risk is "Allows attackers to bypass authentication and access/modify data"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  @high @cwe-798
  Scenario: Hardcoded Database Credentials
    Given the file "src/main/java/com/example/util/DatabaseConfig.java" at line 10
    ...
```

### JSON Summary (security-summary.json)
```json
{
  "total_issues": 15,
  "critical": 3,
  "high": 5,
  "medium": 4,
  "low": 3,
  "top_3_issues": [
    {
      "title": "SQL Injection in authenticate()",
      "file": "src/main/java/com/example/service/AuthService.java",
      "line": 19,
      "priority": "CRITICAL"
    }
  ]
}
```

### Fix Documentation (FIXES_APPLIED.md)
After fixing vulnerabilities, create FIXES_APPLIED.md with:
- Summary of fixes applied
- Before/after code examples
- Security impact explanation
- Testing recommendations

## Important Notes

1. **Use Edit tool** - Don't just describe fixes, actually edit the files
2. **Read assessment first** - Always read security-summary.json and security-report.feature before fixing
3. **Prioritize by severity** - Fix CRITICAL issues first, then HIGH
4. **Document everything** - Create detailed FIXES_APPLIED.md
5. **Don't over-engineer** - Make minimal changes that fix the issue
6. **Preserve imports** - Add necessary imports when using new classes (e.g., PreparedStatement)

## Files Already Fixed

The following vulnerabilities have been remediated:
- ✅ SQL Injection in `AuthService.authenticate()` - Using PreparedStatement
- ✅ Command Injection in `CommandService.executeCommand()` - Using whitelist + ProcessBuilder
- ✅ Insecure Deserialization in `SerializationService.deserialize()` - Using type validation

## Remaining Vulnerabilities (Examples)

These still need to be fixed in future iterations:
- SQL Injection in `UserRepository.java` (multiple methods)
- Path Traversal in `FileService.java`
- XXE in `XmlService.java`
- Weak Crypto in `CryptoUtil.java` (MD5, SHA1, DES, ECB)
- Hardcoded Credentials in `DatabaseConfig.java`
- XSS in `UserController.java`
