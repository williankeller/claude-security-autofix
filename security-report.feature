Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository.findById
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 18
    And the vulnerability type is "SQL Injection"
    When the code "String query = "SELECT * FROM users WHERE id = '" + userId + "'""
    Then the risk is "Allows attackers to execute arbitrary SQL commands and access/modify database"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  @critical @cwe-89
  Scenario: SQL Injection in AuthService.authenticate
    Given the file "src/main/java/com/example/service/AuthService.java" at line 19
    And the vulnerability type is "SQL Injection"
    When the code "String query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'""
    Then the risk is "Authentication bypass allowing unauthorized access to any user account"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  @critical @cwe-78
  Scenario: Command Injection in CommandService.executeCommand
    Given the file "src/main/java/com/example/service/CommandService.java" at line 9
    And the vulnerability type is "Command Injection"
    When the code "Process process = Runtime.getRuntime().exec(command)"
    Then the risk is "Allows attackers to execute arbitrary system commands with application privileges"
    And the recommended fix is "Use ProcessBuilder with input validation and whitelist allowed commands"

  @critical @cwe-502
  Scenario: Insecure Deserialization in SerializationService
    Given the file "src/main/java/com/example/service/SerializationService.java" at line 9
    And the vulnerability type is "Insecure Deserialization"
    When the code "ObjectInputStream ois = new ObjectInputStream(bis); return ois.readObject()"
    Then the risk is "Remote code execution through malicious serialized objects"
    And the recommended fix is "Implement object type validation or use safer serialization formats like JSON"

  @critical @cwe-611
  Scenario: XXE in XmlService.parseXml
    Given the file "src/main/java/com/example/service/XmlService.java" at line 12
    And the vulnerability type is "XML External Entity Injection"
    When the code "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance()"
    Then the risk is "Allows reading arbitrary files from server filesystem and SSRF attacks"
    And the recommended fix is "Disable external entity processing: factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)"

  # Priority: HIGH
  @high @cwe-79
  Scenario: XSS in UserController.doGet
    Given the file "src/main/java/com/example/controller/UserController.java" at line 24
    And the vulnerability type is "Cross-Site Scripting (XSS)"
    When the code "out.println("<h1>Welcome, " + username + "!</h1>")"
    Then the risk is "Allows attackers to inject malicious JavaScript into user browsers"
    And the recommended fix is "Encode user input using OWASP ESAPI or similar: ESAPI.encoder().encodeForHTML(username)"

  @high @cwe-22
  Scenario: Path Traversal in FileService.readFile
    Given the file "src/main/java/com/example/service/FileService.java" at line 12
    And the vulnerability type is "Path Traversal"
    When the code "File file = new File(BASE_DIR + "/" + filename)"
    Then the risk is "Allows reading arbitrary files from the server filesystem"
    And the recommended fix is "Validate and canonicalize file paths: Path resolved = Paths.get(BASE_DIR).resolve(filename).normalize()"

  @high @cwe-798
  Scenario: Hardcoded Credentials in DatabaseConfig
    Given the file "src/main/java/com/example/util/DatabaseConfig.java" at line 10
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String DB_PASSWORD = "admin123!@#""
    Then the risk is "Exposes sensitive credentials in source code accessible to anyone with code access"
    And the recommended fix is "Use environment variables or secure configuration management"

  @high @cwe-327
  Scenario: Weak Cryptography in CryptoUtil.encryptDES
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 18
    And the vulnerability type is "Weak Cryptographic Algorithm"
    When the code "SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.substring(0, 8).getBytes(), "DES")"
    Then the risk is "DES encryption can be easily broken by attackers"
    And the recommended fix is "Use AES-256 with CBC or GCM mode and proper IV generation"

  @high @cwe-259
  Scenario: Hardcoded Encryption Key in CryptoUtil
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 11
    And the vulnerability type is "Hardcoded Encryption Key"
    When the code "private static final String SECRET_KEY = "MySecretKey12345""
    Then the risk is "Same key used for all encryption makes all encrypted data vulnerable"
    And the recommended fix is "Generate keys dynamically and store securely using key management systems"

  # Priority: MEDIUM
  @medium @cwe-330
  Scenario: Weak Random Number Generation in CryptoUtil.generateToken
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 58
    And the vulnerability type is "Weak Random Number Generation"
    When the code "java.util.Random random = new java.util.Random()"
    Then the risk is "Predictable tokens can be guessed by attackers"
    And the recommended fix is "Use SecureRandom for cryptographic purposes"

  @medium @cwe-200
  Scenario: Information Disclosure in AuthService Error Messages
    Given the file "src/main/java/com/example/service/AuthService.java" at line 86
    And the vulnerability type is "Information Disclosure"
    When the code "return "Database error: " + e.getMessage() + " - Query failed for user: " + username"
    Then the risk is "Reveals internal system information and database structure to attackers"
    And the recommended fix is "Return generic error messages and log detailed errors securely"

  @medium @cwe-598
  Scenario: Sensitive Data in URL Parameters
    Given the file "src/main/java/com/example/controller/UserController.java" at line 74
    And the vulnerability type is "Sensitive Data in URL"
    When the code "String newPassword = request.getParameter("password")"
    Then the risk is "Passwords logged in server logs, browser history, and referrer headers"
    And the recommended fix is "Use POST method and request body for sensitive data"

  @medium @cwe-117
  Scenario: Log Injection in LoggingService
    Given the file "src/main/java/com/example/util/LoggingService.java" at line 15
    And the vulnerability type is "Log Injection"
    When the code "String logEntry = timestamp + " - User: " + username + " - Action: " + action"
    Then the risk is "Attackers can inject fake log entries and potentially execute log processing attacks"
    And the recommended fix is "Sanitize log input and use structured logging formats"

  # Priority: LOW
  @low @cwe-521
  Scenario: Weak Password Requirements
    Given the file "src/main/java/com/example/service/AuthService.java" at line 56
    And the vulnerability type is "Weak Password Requirements"
    When the code "return password != null && password.length() >= 4"
    Then the risk is "Weak passwords make accounts vulnerable to brute force attacks"
    And the recommended fix is "Implement strong password policy with minimum 8 chars, mixed case, numbers, symbols"

  @low @cwe-614
  Scenario: Session Management Issues
    Given the file "src/main/java/com/example/service/SessionService.java" at line 16
    And the vulnerability type is "Predictable Session ID"
    When the code "String sessionId = "SESSION_" + (++sessionCounter)"
    Then the risk is "Predictable session IDs can be guessed allowing session hijacking"
    And the recommended fix is "Use cryptographically secure random session ID generation"