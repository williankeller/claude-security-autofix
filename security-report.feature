Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository findById method
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 18
    And the vulnerability type is "SQL Injection"
    When the code "String query = "SELECT * FROM users WHERE id = '" + userId + "'""
    Then the risk is "Allows attackers to execute arbitrary SQL commands and access/modify database"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  @critical @cwe-89
  Scenario: SQL Injection in AuthService authentication
    Given the file "src/main/java/com/example/service/AuthService.java" at line 19
    And the vulnerability type is "SQL Injection"
    When the code "String query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'""
    Then the risk is "Authentication bypass and unauthorized access to user accounts"
    And the recommended fix is "Use PreparedStatement with parameterized queries and proper password hashing"

  @critical @cwe-78
  Scenario: Command Injection in CommandService executeCommand
    Given the file "src/main/java/com/example/service/CommandService.java" at line 9
    And the vulnerability type is "Command Injection"
    When the code "Process process = Runtime.getRuntime().exec(command)"
    Then the risk is "Remote code execution allowing attackers to execute arbitrary system commands"
    And the recommended fix is "Use ProcessBuilder with parameter validation and command whitelisting"

  @critical @cwe-502
  Scenario: Insecure Deserialization in SerializationService
    Given the file "src/main/java/com/example/service/SerializationService.java" at line 9
    And the vulnerability type is "Insecure Deserialization"
    When the code "public Object deserialize(byte[] data)"
    Then the risk is "Remote code execution through malicious serialized objects"
    And the recommended fix is "Validate object types before deserialization or use safer serialization formats like JSON"

  @critical @cwe-611
  Scenario: XXE Vulnerability in XmlService parseXml
    Given the file "src/main/java/com/example/service/XmlService.java" at line 12
    And the vulnerability type is "XML External Entity (XXE)"
    When the code "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance()"
    Then the risk is "Information disclosure and SSRF attacks through external entity processing"
    And the recommended fix is "Disable external entity processing and DTD validation in DocumentBuilderFactory"

  @critical @cwe-22
  Scenario: Path Traversal in FileService readFile
    Given the file "src/main/java/com/example/service/FileService.java" at line 12
    And the vulnerability type is "Path Traversal"
    When the code "File file = new File(BASE_DIR + "/" + filename)"
    Then the risk is "Unauthorized access to sensitive files outside intended directory"
    And the recommended fix is "Validate and canonicalize file paths using Path.normalize() and startsWith() validation"

  # Priority: HIGH
  @high @cwe-798
  Scenario: Hardcoded Database Credentials in DatabaseConfig
    Given the file "src/main/java/com/example/util/DatabaseConfig.java" at line 9
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String DB_PASSWORD = "admin123!@#""
    Then the risk is "Database compromise if source code is exposed"
    And the recommended fix is "Use environment variables or secure configuration files for credentials"

  @high @cwe-79
  Scenario: Cross-Site Scripting in UserController doGet
    Given the file "src/main/java/com/example/controller/UserController.java" at line 24
    And the vulnerability type is "Cross-Site Scripting (XSS)"
    When the code "out.println("<h1>Welcome, " + username + "!</h1>")"
    Then the risk is "Session hijacking and malicious script execution in user browsers"
    And the recommended fix is "HTML encode all user input before output using OWASP Java Encoder"

  @high @cwe-209
  Scenario: Information Exposure in AuthService getUserRole
    Given the file "src/main/java/com/example/service/AuthService.java" at line 84
    And the vulnerability type is "Information Disclosure"
    When the code "return "User " + username + " not found in database""
    Then the risk is "Username enumeration allows attackers to identify valid usernames"
    And the recommended fix is "Return generic error messages without revealing user existence"

  @high @cwe-614
  Scenario: Predictable Session IDs in SessionService
    Given the file "src/main/java/com/example/service/SessionService.java" at line 16
    And the vulnerability type is "Weak Session Management"
    When the code "String sessionId = "SESSION_" + (++sessionCounter)"
    Then the risk is "Session hijacking through predictable session identifier generation"
    And the recommended fix is "Use SecureRandom to generate cryptographically strong session IDs"

  @high @cwe-327
  Scenario: Weak Encryption Algorithm DES in CryptoUtil
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 18
    And the vulnerability type is "Weak Cryptographic Algorithm"
    When the code "SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.substring(0, 8).getBytes(), "DES")"
    Then the risk is "Data can be easily decrypted due to weak 56-bit key length"
    And the recommended fix is "Use AES-256 with CBC or GCM mode and proper key derivation"

  # Priority: MEDIUM
  @medium @cwe-117
  Scenario: Log Injection in LoggingService logUserAction
    Given the file "src/main/java/com/example/util/LoggingService.java" at line 15
    And the vulnerability type is "Log Injection"
    When the code "String logEntry = timestamp + " - User: " + username + " - Action: " + action"
    Then the risk is "Log tampering and false log entries through malicious input"
    And the recommended fix is "Sanitize user input before logging by removing newlines and control characters"

  @medium @cwe-400
  Scenario: ReDoS Vulnerability in InputValidator EMAIL_PATTERN
    Given the file "src/main/java/com/example/util/InputValidator.java" at line 8
    And the vulnerability type is "Regular Expression DoS"
    When the code "Pattern.compile("^([a-zA-Z0-9]+)+@([a-zA-Z0-9]+\\.)+[a-zA-Z]{2,}$")"
    Then the risk is "Denial of service through catastrophic backtracking in regex"
    And the recommended fix is "Use non-backtracking regex patterns or limit input length"

  @medium @cwe-601
  Scenario: Open Redirect in UserController handleRedirect
    Given the file "src/main/java/com/example/controller/UserController.java" at line 53
    And the vulnerability type is "Open Redirect"
    When the code "response.sendRedirect(redirectUrl)"
    Then the risk is "Phishing attacks through malicious redirect URLs"
    And the recommended fix is "Validate redirect URLs against whitelist of allowed domains"

  # Priority: LOW
  @low @cwe-200
  Scenario: Sensitive Data in User toString Method
    Given the file "src/main/java/com/example/model/User.java" at line 42
    And the vulnerability type is "Information Exposure"
    When the code "return "User{id='" + id + "', name='" + name + "', email='" + email + "', password='" + password + "', role='" + role + "'}"
    Then the risk is "Password exposure in logs and debug output"
    And the recommended fix is "Exclude sensitive fields from toString() method"

  @low @cwe-532
  Scenario: Sensitive Data Logging in LoggingService
    Given the file "src/main/java/com/example/util/LoggingService.java" at line 31
    And the vulnerability type is "Insertion of Sensitive Information Into Log File"
    When the code "String logEntry = String.format("%s - PAYMENT: user=%s, card=%s, amount=%.2f", timestamp, userId, cardNumber, amount)"
    Then the risk is "Credit card numbers exposed in log files"
    And the recommended fix is "Mask sensitive data in logs (e.g., show only last 4 digits of card)"