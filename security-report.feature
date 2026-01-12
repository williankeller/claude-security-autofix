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
    Then the risk is "Allows attackers to execute arbitrary SQL commands, potentially leading to data breach, data manipulation, or privilege escalation"
    And the recommended fix is "Use PreparedStatement with parameterized queries instead of string concatenation"

  @critical @cwe-89
  Scenario: SQL Injection in AuthService authentication method
    Given the file "src/main/java/com/example/service/AuthService.java" at line 19-20
    And the vulnerability type is "SQL Injection"
    When the code "String query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'""
    Then the risk is "Authentication bypass allowing unauthorized access to user accounts"
    And the recommended fix is "Use PreparedStatement with parameterized queries and proper password hashing"

  @critical @cwe-78
  Scenario: Command Injection in CommandService executeCommand method
    Given the file "src/main/java/com/example/service/CommandService.java" at line 9
    And the vulnerability type is "Command Injection"
    When the code "Process process = Runtime.getRuntime().exec(command);"
    Then the risk is "Remote code execution allowing attackers to run arbitrary commands on the server"
    And the recommended fix is "Use ProcessBuilder with validated command arrays, avoid user input in command execution"

  @critical @cwe-502
  Scenario: Insecure Deserialization in SerializationService
    Given the file "src/main/java/com/example/service/SerializationService.java" at line 9-12
    And the vulnerability type is "Insecure Deserialization"
    When the code "ObjectInputStream ois = new ObjectInputStream(bis); return ois.readObject();"
    Then the risk is "Remote code execution through malicious serialized objects"
    And the recommended fix is "Implement whitelist-based deserialization filtering or use safer serialization formats like JSON"

  @critical @cwe-611
  Scenario: XXE Injection in XmlService parseXml method
    Given the file "src/main/java/com/example/service/XmlService.java" at line 12-16
    And the vulnerability type is "XML External Entity (XXE) Injection"
    When the code "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); DocumentBuilder builder = factory.newDocumentBuilder();"
    Then the risk is "Information disclosure, SSRF attacks, and potential remote code execution"
    And the recommended fix is "Disable external entity processing by setting factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)"

  # Priority: HIGH
  @high @cwe-79
  Scenario: Cross-Site Scripting in UserController doGet method
    Given the file "src/main/java/com/example/controller/UserController.java" at line 24-25
    And the vulnerability type is "Reflected Cross-Site Scripting (XSS)"
    When the code "out.println("<h1>Welcome, " + username + "!</h1>"); out.println("<p>Your message: " + message + "</p>");"
    Then the risk is "Session hijacking, credential theft, and malicious script execution in user browsers"
    And the recommended fix is "Encode user input using OWASP Java Encoder or similar library before rendering in HTML"

  @high @cwe-22
  Scenario: Path Traversal in FileService readFile method
    Given the file "src/main/java/com/example/service/FileService.java" at line 12
    And the vulnerability type is "Path Traversal"
    When the code "File file = new File(BASE_DIR + "/" + filename);"
    Then the risk is "Unauthorized access to sensitive files outside intended directory"
    And the recommended fix is "Validate and canonicalize file paths, ensure they stay within BASE_DIR bounds"

  @high @cwe-798
  Scenario: Hardcoded Credentials in AuthService
    Given the file "src/main/java/com/example/service/AuthService.java" at line 12-13
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String ADMIN_USER = "admin"; private static final String ADMIN_PASS = "P@ssw0rd123";"
    Then the risk is "Unauthorized administrative access if credentials are discovered"
    And the recommended fix is "Store credentials in secure configuration files or environment variables, use proper authentication mechanisms"

  @high @cwe-327
  Scenario: Use of Weak Cryptographic Algorithm DES
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 18-19
    And the vulnerability type is "Weak Encryption Algorithm"
    When the code "SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.substring(0, 8).getBytes(), "DES"); Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");"
    Then the risk is "Data can be easily decrypted due to weak 56-bit key size and known vulnerabilities in DES"
    And the recommended fix is "Use AES-256 with CBC or GCM mode and proper initialization vectors"

  # Priority: MEDIUM
  @medium @cwe-330
  Scenario: Use of Cryptographically Weak PRNG
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 58
    And the vulnerability type is "Weak Random Number Generation"
    When the code "java.util.Random random = new java.util.Random();"
    Then the risk is "Predictable tokens that can be guessed by attackers"
    And the recommended fix is "Use SecureRandom for cryptographic purposes"

  @medium @cwe-327
  Scenario: Use of Deprecated Hash Algorithm MD5
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 36
    And the vulnerability type is "Weak Hash Algorithm"
    When the code "MessageDigest md = MessageDigest.getInstance("MD5");"
    Then the risk is "Hash collisions and rainbow table attacks due to MD5 weaknesses"
    And the recommended fix is "Use SHA-256 or stronger hash algorithms for security purposes"

  @medium @cwe-200
  Scenario: Information Disclosure in Error Messages
    Given the file "src/main/java/com/example/service/AuthService.java" at line 86
    And the vulnerability type is "Information Disclosure"
    When the code "return "Database error: " + e.getMessage() + " - Query failed for user: " + username;"
    Then the risk is "Sensitive system information and user enumeration through error messages"
    And the recommended fix is "Return generic error messages to users, log detailed errors securely"

  @medium @cwe-312
  Scenario: Cleartext Storage and Transmission of Passwords
    Given the file "src/main/java/com/example/service/AuthService.java" at line 50-51
    And the vulnerability type is "Sensitive Data Exposure"
    When the code "logger.info("Login attempt - User: " + username + ", Password: " + password + ", Success: " + success);"
    Then the risk is "Password exposure in log files compromising user accounts"
    And the recommended fix is "Never log passwords, use secure logging practices for authentication events"

  # Priority: LOW
  @low @cwe-601
  Scenario: Open Redirect in UserController
    Given the file "src/main/java/com/example/controller/UserController.java" at line 53
    And the vulnerability type is "Open Redirect"
    When the code "response.sendRedirect(redirectUrl);"
    Then the risk is "Phishing attacks by redirecting users to malicious sites"
    And the recommended fix is "Validate redirect URLs against a whitelist of allowed domains"

  @low @cwe-521
  Scenario: Weak Password Requirements
    Given the file "src/main/java/com/example/service/AuthService.java" at line 56
    And the vulnerability type is "Weak Password Policy"
    When the code "return password != null && password.length() >= 4;"
    Then the risk is "Weak passwords susceptible to brute force attacks"
    And the recommended fix is "Implement strong password requirements: minimum 8 characters, mixed case, numbers, special characters"

  @low @cwe-384
  Scenario: Session Fixation Vulnerability
    Given the file "src/main/java/com/example/controller/UserController.java" at line 64
    And the vulnerability type is "Session Fixation"
    When the code "HttpSession session = request.getSession();"
    Then the risk is "Session hijacking through session ID fixation attacks"
    And the recommended fix is "Regenerate session ID after successful authentication using session.invalidate() and creating new session"