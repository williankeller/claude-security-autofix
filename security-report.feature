Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in PaymentService
    Given the file "src/main/java/com/example/service/PaymentService.java" at line 16
    And the vulnerability type is "SQL Injection"
    When the code "String query = "INSERT INTO payments (card_number, amount, order_id) VALUES ('" + cardNumber + "', '" + amount + "', '" + oderId + "')";"
    Then the risk is "Allows attackers to execute arbitrary SQL commands and access sensitive payment data"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  @critical @cwe-89
  Scenario: SQL Injection in UserRepository findById
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 18
    And the vulnerability type is "SQL Injection"
    When the code "String query = "SELECT * FROM users WHERE id = '" + userId + "'";"
    Then the risk is "Allows attackers to bypass authentication and extract user data"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  @critical @cwe-89
  Scenario: SQL Injection in AuthService authentication
    Given the file "src/main/java/com/example/service/AuthService.java" at line 19
    And the vulnerability type is "SQL Injection"
    When the code "String query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";"
    Then the risk is "Authentication bypass allowing unauthorized access to any account"
    And the recommended fix is "Use PreparedStatement with parameterized queries and proper password hashing"

  @critical @cwe-78
  Scenario: Command Injection in CommandService
    Given the file "src/main/java/com/example/service/CommandService.java" at line 9
    And the vulnerability type is "Command Injection"
    When the code "Process process = Runtime.getRuntime().exec(command);"
    Then the risk is "Allows attackers to execute arbitrary system commands"
    And the recommended fix is "Use ProcessBuilder with argument validation or avoid user-controlled command execution"

  @critical @cwe-502
  Scenario: Insecure Deserialization in SerializationService
    Given the file "src/main/java/com/example/service/SerializationService.java" at line 11
    And the vulnerability type is "Insecure Deserialization"
    When the code "ObjectInputStream ois = new ObjectInputStream(bis); return ois.readObject();"
    Then the risk is "Remote code execution via malicious serialized objects"
    And the recommended fix is "Implement object input stream filtering or use safe serialization formats like JSON"

  # Priority: HIGH
  @high @cwe-611
  Scenario: XML External Entity (XXE) Injection in XmlService
    Given the file "src/main/java/com/example/service/XmlService.java" at line 12
    And the vulnerability type is "XXE Injection"
    When the code "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();"
    Then the risk is "Allows attackers to read local files and perform SSRF attacks"
    And the recommended fix is "Disable external entity processing and DTD processing in DocumentBuilderFactory"

  @high @cwe-22
  Scenario: Path Traversal in FileService
    Given the file "src/main/java/com/example/service/FileService.java" at line 12
    And the vulnerability type is "Path Traversal"
    When the code "File file = new File(BASE_DIR + "/" + filename);"
    Then the risk is "Allows attackers to access files outside the intended directory"
    And the recommended fix is "Validate and canonicalize file paths, check if resolved path is within allowed directory"

  @high @cwe-79
  Scenario: Cross-Site Scripting (XSS) in UserController
    Given the file "src/main/java/com/example/controller/UserController.java" at line 24
    And the vulnerability type is "Reflected XSS"
    When the code "out.println("<h1>Welcome, " + username + "!</h1>");"
    Then the risk is "Allows attackers to execute malicious JavaScript in user browsers"
    And the recommended fix is "HTML encode user input before reflecting in response"

  @high @cwe-208
  Scenario: Information Disclosure in AuthService
    Given the file "src/main/java/com/example/service/AuthService.java" at line 84
    And the vulnerability type is "Information Disclosure"
    When the code "return "User " + username + " not found in database";"
    Then the risk is "Username enumeration allows attackers to identify valid usernames"
    And the recommended fix is "Return generic error messages that don't reveal username validity"

  @high @cwe-327
  Scenario: Use of Broken Cryptographic Algorithm (DES)
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 18
    And the vulnerability type is "Weak Cryptography"
    When the code "SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.substring(0, 8).getBytes(), "DES");"
    Then the risk is "DES encryption can be easily broken by modern computing power"
    And the recommended fix is "Use AES-256 with CBC or GCM mode instead of DES"

  # Priority: MEDIUM
  @medium @cwe-798
  Scenario: Hardcoded API Key in PaymentService
    Given the file "src/main/java/com/example/service/PaymentService.java" at line 11
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String PAYMENT_API_KEY = "pk_live_abc123xyz789";"
    Then the risk is "API key exposed in source code can be used by attackers"
    And the recommended fix is "Store API keys in environment variables or secure configuration"

  @medium @cwe-532
  Scenario: Logging Sensitive Payment Data
    Given the file "src/main/java/com/example/service/PaymentService.java" at line 24
    And the vulnerability type is "Information Exposure Through Log Files"
    When the code "logger.info("Processing payment: card=" + cardNumber + ", cvv=" + cvv + ", amount=" + amount);"
    Then the risk is "Credit card numbers and CVV codes logged in plain text"
    And the recommended fix is "Remove sensitive data from logs or mask/tokenize sensitive fields"

  @medium @cwe-327
  Scenario: Use of Weak Hash Algorithm (MD5)
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 36
    And the vulnerability type is "Weak Cryptography"
    When the code "MessageDigest md = MessageDigest.getInstance("MD5");"
    Then the risk is "MD5 hashes can be easily cracked using rainbow tables"
    And the recommended fix is "Use SHA-256 or stronger hash algorithms with salt"

  @medium @cwe-614
  Scenario: Sensitive Cookie Without Secure Flag
    Given the file "src/main/java/com/example/controller/UserController.java" at line 64
    And the vulnerability type is "Insecure Session Management"
    When the code "HttpSession session = request.getSession();"
    Then the risk is "Session cookies transmitted over unencrypted connections"
    And the recommended fix is "Set secure and httpOnly flags on session cookies"

  @medium @cwe-601
  Scenario: Open Redirect Vulnerability
    Given the file "src/main/java/com/example/controller/UserController.java" at line 53
    And the vulnerability type is "Open Redirect"
    When the code "response.sendRedirect(redirectUrl);"
    Then the risk is "Allows attackers to redirect users to malicious websites"
    And the recommended fix is "Validate redirect URLs against whitelist of allowed domains"

  # Priority: LOW
  @low @cwe-330
  Scenario: Use of Cryptographically Weak PRNG
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 58
    And the vulnerability type is "Weak Random Number Generation"
    When the code "java.util.Random random = new java.util.Random();"
    Then the risk is "Predictable tokens can be guessed by attackers"
    And the recommended fix is "Use SecureRandom for cryptographic purposes"

  @low @cwe-209
  Scenario: Stack Trace Information Disclosure
    Given the file "src/main/java/com/example/service/AuthService.java" at line 26
    And the vulnerability type is "Information Disclosure"
    When the code "e.printStackTrace();"
    Then the risk is "Stack traces may reveal internal application structure"
    And the recommended fix is "Log errors securely without exposing stack traces to users"

  @low @cwe-521
  Scenario: Weak Password Requirements
    Given the file "src/main/java/com/example/service/AuthService.java" at line 56
    And the vulnerability type is "Weak Password Policy"
    When the code "return password != null && password.length() >= 4;"
    Then the risk is "Weak passwords are easily guessed or brute-forced"
    And the recommended fix is "Implement strong password policy with complexity requirements"