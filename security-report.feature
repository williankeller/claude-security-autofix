Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository findById
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 18
    And the vulnerability type is "SQL Injection"
    When the code "String query = \"SELECT * FROM users WHERE id = '\" + userId + \"'\";"
    Then the risk is "Allows attackers to execute arbitrary SQL commands and access/modify database data"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  @critical @cwe-89
  Scenario: SQL Injection in AuthService authenticate
    Given the file "src/main/java/com/example/service/AuthService.java" at line 19
    And the vulnerability type is "SQL Injection"
    When the code "String query = \"SELECT * FROM users WHERE username = '\" + username + \"' AND password = '\" + password + \"'\";"
    Then the risk is "Authentication bypass allowing attackers to login as any user"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  @critical @cwe-78
  Scenario: Command Injection in CommandService executeCommand
    Given the file "src/main/java/com/example/service/CommandService.java" at line 9
    And the vulnerability type is "Command Injection"
    When the code "Process process = Runtime.getRuntime().exec(command);"
    Then the risk is "Remote code execution allowing attackers to run arbitrary system commands"
    And the recommended fix is "Use ProcessBuilder with command allowlist and input validation"

  @critical @cwe-502
  Scenario: Insecure Deserialization in SerializationService
    Given the file "src/main/java/com/example/service/SerializationService.java" at line 12
    And the vulnerability type is "Insecure Deserialization"
    When the code "return ois.readObject();"
    Then the risk is "Remote code execution through malicious serialized objects"
    And the recommended fix is "Implement ObjectInputFilter or use safe serialization formats like JSON"

  # Priority: HIGH
  @high @cwe-22
  Scenario: Path Traversal in FileService readFile
    Given the file "src/main/java/com/example/service/FileService.java" at line 12
    And the vulnerability type is "Path Traversal"
    When the code "File file = new File(BASE_DIR + \"/\" + filename);"
    Then the risk is "Attackers can read arbitrary files outside the intended directory"
    And the recommended fix is "Validate and canonicalize file paths, use Path.resolve() with containment checks"

  @high @cwe-611
  Scenario: XXE Vulnerability in XmlService parseXml
    Given the file "src/main/java/com/example/service/XmlService.java" at line 14
    And the vulnerability type is "XML External Entity (XXE)"
    When the code "DocumentBuilder builder = factory.newDocumentBuilder();"
    Then the risk is "Information disclosure and SSRF through external entity processing"
    And the recommended fix is "Disable external entity processing: factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)"

  @high @cwe-79
  Scenario: Cross-Site Scripting in UserController
    Given the file "src/main/java/com/example/controller/UserController.java" at line 24
    And the vulnerability type is "Cross-Site Scripting (XSS)"
    When the code "out.println(\"<h1>Welcome, \" + username + \"!</h1>\");"
    Then the risk is "Client-side code execution allowing session hijacking and data theft"
    And the recommended fix is "HTML encode user input using OWASP Java Encoder or similar library"

  @high @cwe-327
  Scenario: Weak Cryptographic Algorithm DES
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 19
    And the vulnerability type is "Weak Cryptographic Algorithm"
    When the code "Cipher cipher = Cipher.getInstance(\"DES/ECB/PKCS5Padding\");"
    Then the risk is "Data encrypted with DES can be easily broken by modern attacks"
    And the recommended fix is "Use AES-256 with CBC or GCM mode and proper IV generation"

  @high @cwe-798
  Scenario: Hardcoded Database Credentials
    Given the file "src/main/java/com/example/service/AuthService.java" at line 92
    And the vulnerability type is "Hardcoded Credentials"
    When the code "DriverManager.getConnection(\"jdbc:mysql://localhost:3306/myapp\", \"root\", \"root123\")"
    Then the risk is "Database compromise if source code is exposed"
    And the recommended fix is "Use environment variables or secure configuration management"

  # Priority: MEDIUM
  @medium @cwe-532
  Scenario: Sensitive Data in Logs
    Given the file "src/main/java/com/example/service/AuthService.java" at line 50
    And the vulnerability type is "Information Exposure Through Log Files"
    When the code "logger.info(\"Login attempt - User: \" + username + \", Password: \" + password)"
    Then the risk is "Sensitive credentials exposed in application logs"
    And the recommended fix is "Never log passwords or sensitive data, log only necessary information"

  @medium @cwe-330
  Scenario: Weak Random Number Generation
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 58
    And the vulnerability type is "Use of Cryptographically Weak PRNG"
    When the code "java.util.Random random = new java.util.Random();"
    Then the risk is "Predictable tokens allowing session hijacking or privilege escalation"
    And the recommended fix is "Use SecureRandom for cryptographic purposes"

  @medium @cwe-256
  Scenario: Plaintext Password Storage
    Given the file "src/main/java/com/example/service/AuthService.java" at line 43
    And the vulnerability type is "Unprotected Storage of Credentials"
    When the code "INSERT INTO users (username, password) VALUES"
    Then the risk is "User passwords stored in plaintext can be easily compromised"
    And the recommended fix is "Hash passwords using bcrypt, scrypt, or Argon2"

  # Priority: LOW
  @low @cwe-601
  Scenario: Open Redirect Vulnerability
    Given the file "src/main/java/com/example/controller/UserController.java" at line 53
    And the vulnerability type is "URL Redirection to Untrusted Site"
    When the code "response.sendRedirect(redirectUrl);"
    Then the risk is "Phishing attacks using application domain as trusted redirect source"
    And the recommended fix is "Validate redirect URLs against allowlist of trusted domains"

  @low @cwe-209
  Scenario: Information Disclosure in Error Messages
    Given the file "src/main/java/com/example/service/AuthService.java" at line 86
    And the vulnerability type is "Information Exposure Through Error Messages"
    When the code "return \"Database error: \" + e.getMessage()"
    Then the risk is "Database schema and internal information leaked to attackers"
    And the recommended fix is "Return generic error messages, log detailed errors server-side"

  @low @cwe-693
  Scenario: Session Fixation Vulnerability
    Given the file "src/main/java/com/example/controller/UserController.java" at line 64
    And the vulnerability type is "Session Fixation"
    When the code "HttpSession session = request.getSession();"
    Then the risk is "Attackers can hijack user sessions through session ID fixation"
    And the recommended fix is "Regenerate session ID after successful authentication"