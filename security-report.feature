Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in AuthService.createUser
    Given the file "src/main/java/com/example/service/AuthService.java" at line 43
    And the vulnerability type is "SQL Injection"
    When the code "INSERT INTO users (username, password) VALUES ('" + username + "', '" + password + "')"
    Then the risk is "Allows attackers to execute arbitrary SQL commands and bypass authentication"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in AuthService.resetPassword
    Given the file "src/main/java/com/example/service/AuthService.java" at line 66
    And the vulnerability type is "SQL Injection"
    When the code "UPDATE users SET password = '" + newPassword + "' WHERE reset_token = '" + token + "'"
    Then the risk is "Allows attackers to execute arbitrary SQL commands and modify any user's password"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in AuthService.getUserRole
    Given the file "src/main/java/com/example/service/AuthService.java" at line 79
    And the vulnerability type is "SQL Injection"
    When the code "SELECT role FROM users WHERE username = '" + username + "'"
    Then the risk is "Allows attackers to extract sensitive user role information and database contents"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in PaymentService.processPayment
    Given the file "src/main/java/com/example/service/PaymentService.java" at line 16
    And the vulnerability type is "SQL Injection"
    When the code "INSERT INTO payments (card_number, amount, order_id) VALUES ('" + cardNumber + "', '" + amount + "', '" + orderId + "')"
    Then the risk is "Allows attackers to manipulate payment records and extract financial data"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository.findById
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 18
    And the vulnerability type is "SQL Injection"
    When the code "SELECT * FROM users WHERE id = '" + userId + "'"
    Then the risk is "Allows attackers to extract user data and bypass access controls"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository.searchByName
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 31
    And the vulnerability type is "SQL Injection"
    When the code "SELECT * FROM users WHERE name LIKE '%" + name + "%'"
    Then the risk is "Allows attackers to extract user data and perform unauthorized searches"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository.deleteUser
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 43
    And the vulnerability type is "SQL Injection"
    When the code "DELETE FROM users WHERE id = " + userId"
    Then the risk is "Allows attackers to delete arbitrary user accounts"
    And the recommended fix is "Use PreparedStatement with parameterized queries"

  # Priority: CRITICAL
  @critical @cwe-89
  Scenario: SQL Injection in UserRepository.findAllSorted
    Given the file "src/main/java/com/example/repository/UserRepository.java" at line 51
    And the vulnerability type is "SQL Injection"
    When the code "SELECT * FROM users ORDER BY " + sortColumn"
    Then the risk is "Allows attackers to extract database schema and user data"
    And the recommended fix is "Validate sortColumn against whitelist of allowed columns"

  # Priority: CRITICAL
  @critical @cwe-78
  Scenario: Command Injection in CommandService.pingHost
    Given the file "src/main/java/com/example/service/CommandService.java" at line 46
    And the vulnerability type is "Command Injection"
    When the code "ping -c 4 " + hostname"
    Then the risk is "Allows attackers to execute arbitrary system commands with server privileges"
    And the recommended fix is "Use ProcessBuilder with input validation and command whitelisting"

  # Priority: CRITICAL
  @critical @cwe-78
  Scenario: Command Injection in CommandService.runShellCommand
    Given the file "src/main/java/com/example/service/CommandService.java" at line 63
    And the vulnerability type is "Command Injection"
    When the code "String[] cmd = {"/bin/sh", "-c", "echo " + userInput};"
    Then the risk is "Allows attackers to execute arbitrary shell commands"
    And the recommended fix is "Avoid shell execution with user input or use strict input validation"

  # Priority: CRITICAL
  @critical @cwe-78
  Scenario: Command Injection in CommandService.compressFile
    Given the file "src/main/java/com/example/service/CommandService.java" at line 80
    And the vulnerability type is "Command Injection"
    When the code "Runtime.getRuntime().exec("gzip " + filename);"
    Then the risk is "Allows attackers to execute arbitrary commands by manipulating filename"
    And the recommended fix is "Use ProcessBuilder with validated file paths"

  # Priority: CRITICAL
  @critical @cwe-502
  Scenario: Insecure Deserialization in SerializationService.loadObject
    Given the file "src/main/java/com/example/service/SerializationService.java" at line 52
    And the vulnerability type is "Insecure Deserialization"
    When the code "ObjectInputStream ois = new ObjectInputStream(fis); Object obj = ois.readObject();"
    Then the risk is "Allows attackers to execute arbitrary code by deserializing malicious objects from files"
    And the recommended fix is "Use ValidatingObjectInputStream with class whitelisting"

  # Priority: CRITICAL
  @critical @cwe-502
  Scenario: Insecure Deserialization in SerializationService.receiveObject
    Given the file "src/main/java/com/example/service/SerializationService.java" at line 61
    And the vulnerability type is "Insecure Deserialization"
    When the code "ObjectInputStream ois = new ObjectInputStream(networkStream); return ois.readObject();"
    Then the risk is "Allows attackers to execute arbitrary code by sending malicious objects over network"
    And the recommended fix is "Use ValidatingObjectInputStream with class whitelisting"

  # Priority: CRITICAL
  @critical @cwe-611
  Scenario: XML External Entity (XXE) in XmlService.parseXml
    Given the file "src/main/java/com/example/service/XmlService.java" at line 12
    And the vulnerability type is "XML External Entity (XXE)"
    When the code "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); DocumentBuilder builder = factory.newDocumentBuilder();"
    Then the risk is "Allows attackers to read local files, perform SSRF attacks, and cause DoS"
    And the recommended fix is "Disable external entity processing with factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)"

  # Priority: CRITICAL
  @critical @cwe-611
  Scenario: XML External Entity (XXE) in XmlService.parseXmlFile
    Given the file "src/main/java/com/example/service/XmlService.java" at line 21
    And the vulnerability type is "XML External Entity (XXE)"
    When the code "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); DocumentBuilder builder = factory.newDocumentBuilder();"
    Then the risk is "Allows attackers to read local files and perform SSRF attacks via file upload"
    And the recommended fix is "Disable external entity processing with factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)"

  # Priority: CRITICAL
  @critical @cwe-22
  Scenario: Path Traversal in FileService.readFile
    Given the file "src/main/java/com/example/service/FileService.java" at line 12
    And the vulnerability type is "Path Traversal"
    When the code "File file = new File(BASE_DIR + "/" + filename);"
    Then the risk is "Allows attackers to read arbitrary files from the filesystem using ../../../etc/passwd"
    And the recommended fix is "Validate and canonicalize paths, check they stay within BASE_DIR"

  # Priority: CRITICAL
  @critical @cwe-22
  Scenario: Path Traversal in FileService.writeFile
    Given the file "src/main/java/com/example/service/FileService.java" at line 18
    And the vulnerability type is "Path Traversal"
    When the code "File file = new File(BASE_DIR + "/" + filename);"
    Then the risk is "Allows attackers to write files anywhere on the filesystem"
    And the recommended fix is "Validate and canonicalize paths, check they stay within BASE_DIR"

  # Priority: CRITICAL
  @critical @cwe-22
  Scenario: Path Traversal in FileService.deleteFile
    Given the file "src/main/java/com/example/service/FileService.java" at line 31
    And the vulnerability type is "Path Traversal"
    When the code "File file = new File(filepath);"
    Then the risk is "Allows attackers to delete arbitrary files on the filesystem"
    And the recommended fix is "Validate file paths and restrict to allowed directories"

  # Priority: CRITICAL
  @critical @cwe-79
  Scenario: Cross-Site Scripting (XSS) in UserController.doGet
    Given the file "src/main/java/com/example/controller/UserController.java" at line 24
    And the vulnerability type is "Cross-Site Scripting (XSS)"
    When the code "out.println("<h1>Welcome, " + username + "!</h1>");"
    Then the risk is "Allows attackers to execute malicious JavaScript in user browsers"
    And the recommended fix is "HTML encode user input before output using OWASP Java Encoder"

  # Priority: CRITICAL
  @critical @cwe-79
  Scenario: Cross-Site Scripting (XSS) in UserController.doPost
    Given the file "src/main/java/com/example/controller/UserController.java" at line 41
    And the vulnerability type is "Cross-Site Scripting (XSS)"
    When the code "out.println("<p class='error'>Invalid email: " + email + "</p>");"
    Then the risk is "Allows attackers to execute malicious JavaScript via error messages"
    And the recommended fix is "HTML encode user input before output using OWASP Java Encoder"

  # Priority: HIGH
  @high @cwe-798
  Scenario: Hardcoded Credentials in AuthService
    Given the file "src/main/java/com/example/service/AuthService.java" at line 12
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String ADMIN_PASS = "P@ssw0rd123";"
    Then the risk is "Exposes admin credentials in source code, enabling unauthorized access"
    And the recommended fix is "Store credentials in environment variables or secure configuration"

  # Priority: HIGH
  @high @cwe-798
  Scenario: Hardcoded Database Credentials in DatabaseConfig
    Given the file "src/main/java/com/example/util/DatabaseConfig.java" at line 9
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String DB_PASSWORD = "admin123!@#";"
    Then the risk is "Exposes database credentials in source code"
    And the recommended fix is "Store credentials in environment variables or encrypted configuration"

  # Priority: HIGH
  @high @cwe-798
  Scenario: Hardcoded API Keys in DatabaseConfig
    Given the file "src/main/java/com/example/util/DatabaseConfig.java" at line 14
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";"
    Then the risk is "Exposes AWS credentials allowing unauthorized cloud resource access"
    And the recommended fix is "Use IAM roles or environment variables for AWS credentials"

  # Priority: HIGH
  @high @cwe-798
  Scenario: Hardcoded Payment API Key in PaymentService
    Given the file "src/main/java/com/example/service/PaymentService.java" at line 11
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String PAYMENT_API_KEY = "pk_live_abc123xyz789";"
    Then the risk is "Exposes payment processor API key enabling financial fraud"
    And the recommended fix is "Store API keys in secure configuration or environment variables"

  # Priority: HIGH
  @high @cwe-798
  Scenario: Hardcoded SMTP Credentials in EmailService
    Given the file "src/main/java/com/example/service/EmailService.java" at line 7
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String SMTP_PASS = "smtp_password_123";"
    Then the risk is "Exposes email service credentials enabling email abuse"
    And the recommended fix is "Store credentials in environment variables or secure vault"

  # Priority: HIGH
  @high @cwe-327
  Scenario: Weak Cryptographic Algorithm DES in CryptoUtil
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 18
    And the vulnerability type is "Weak Cryptography"
    When the code "SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.substring(0, 8).getBytes(), "DES");"
    Then the risk is "DES encryption can be easily broken by modern attacks"
    And the recommended fix is "Use AES-256 with secure mode like GCM or CBC with proper IV"

  # Priority: HIGH
  @high @cwe-327
  Scenario: Insecure ECB Mode in CryptoUtil
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 28
    And the vulnerability type is "Weak Cryptography"
    When the code "Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");"
    Then the risk is "ECB mode reveals patterns in encrypted data"
    And the recommended fix is "Use AES/GCM/NoPadding or AES/CBC/PKCS5Padding with random IV"

  # Priority: HIGH
  @high @cwe-327
  Scenario: Weak Hash Algorithm MD5 in CryptoUtil
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 36
    And the vulnerability type is "Weak Cryptography"
    When the code "MessageDigest md = MessageDigest.getInstance("MD5");"
    Then the risk is "MD5 is cryptographically broken and vulnerable to collision attacks"
    And the recommended fix is "Use SHA-256 or stronger hash algorithms"

  # Priority: HIGH
  @high @cwe-327
  Scenario: Deprecated Hash Algorithm SHA1 in CryptoUtil
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 47
    And the vulnerability type is "Weak Cryptography"
    When the code "MessageDigest md = MessageDigest.getInstance("SHA-1");"
    Then the risk is "SHA-1 is deprecated and vulnerable to collision attacks"
    And the recommended fix is "Use SHA-256 or stronger hash algorithms"

  # Priority: HIGH
  @high @cwe-338
  Scenario: Insecure Random Number Generation in CryptoUtil
    Given the file "src/main/java/com/example/util/CryptoUtil.java" at line 58
    And the vulnerability type is "Weak Random Number Generation"
    When the code "java.util.Random random = new java.util.Random();"
    Then the risk is "Predictable random numbers can be exploited for session hijacking"
    And the recommended fix is "Use SecureRandom for cryptographic operations"

  # Priority: HIGH
  @high @cwe-338
  Scenario: Predictable Session ID Generation in SessionService
    Given the file "src/main/java/com/example/service/SessionService.java" at line 16
    And the vulnerability type is "Weak Session Management"
    When the code "String sessionId = "SESSION_" + (++sessionCounter);"
    Then the risk is "Sequential session IDs are easily predictable enabling session hijacking"
    And the recommended fix is "Use SecureRandom to generate cryptographically strong session IDs"

  # Priority: HIGH
  @high @cwe-601
  Scenario: Open Redirect in UserController
    Given the file "src/main/java/com/example/controller/UserController.java" at line 53
    And the vulnerability type is "Open Redirect"
    When the code "response.sendRedirect(redirectUrl);"
    Then the risk is "Allows attackers to redirect users to malicious websites for phishing"
    And the recommended fix is "Validate redirect URLs against whitelist of allowed domains"

  # Priority: MEDIUM
  @medium @cwe-532
  Scenario: Sensitive Data Logging in AuthService
    Given the file "src/main/java/com/example/service/AuthService.java" at line 51
    And the vulnerability type is "Information Exposure"
    When the code "logger.info("Login attempt - User: " + username + ", Password: " + password"
    Then the risk is "Passwords logged in plaintext can be accessed by unauthorized users"
    And the recommended fix is "Never log passwords or other sensitive data"

  # Priority: MEDIUM
  @medium @cwe-532
  Scenario: Sensitive Payment Data Logging in PaymentService
    Given the file "src/main/java/com/example/service/PaymentService.java" at line 24
    And the vulnerability type is "Information Exposure"
    When the code "logger.info("Processing payment: card=" + cardNumber + ", cvv=" + cvv"
    Then the risk is "Credit card data logged in plaintext violates PCI DSS compliance"
    And the recommended fix is "Never log credit card numbers, CVV codes, or other payment data"

  # Priority: MEDIUM
  @medium @cwe-532
  Scenario: Sensitive Authentication Data Logging in LoggingService
    Given the file "src/main/java/com/example/util/LoggingService.java" at line 22
    And the vulnerability type is "Information Exposure"
    When the code "String logEntry = String.format("%s - AUTH: user=%s, pass=%s, success=%s""
    Then the risk is "Passwords and authentication details exposed in log files"
    And the recommended fix is "Never log passwords or authentication secrets"

  # Priority: MEDIUM
  @medium @cwe-532
  Scenario: Credit Card Logging in LoggingService
    Given the file "src/main/java/com/example/util/LoggingService.java" at line 30
    And the vulnerability type is "Information Exposure"
    When the code "String logEntry = String.format("%s - PAYMENT: user=%s, card=%s, amount=%.2f""
    Then the risk is "Credit card numbers logged violate PCI DSS and privacy regulations"
    And the recommended fix is "Never log credit card numbers or other PCI data"

  # Priority: MEDIUM
  @medium @cwe-532
  Scenario: Database Credentials in Logs in DatabaseConfig
    Given the file "src/main/java/com/example/util/DatabaseConfig.java" at line 30
    And the vulnerability type is "Information Exposure"
    When the code "System.out.println("Password: " + DB_PASSWORD);"
    Then the risk is "Database credentials exposed in console and log files"
    And the recommended fix is "Never log or print database credentials"

  # Priority: MEDIUM
  @medium @cwe-209
  Scenario: Information Disclosure in Error Messages in AuthService
    Given the file "src/main/java/com/example/service/AuthService.java" at line 87
    And the vulnerability type is "Information Exposure"
    When the code "return "Database error: " + e.getMessage() + " - Query failed for user: " + username;"
    Then the risk is "Detailed error messages reveal database schema and system information"
    And the recommended fix is "Return generic error messages and log detailed errors server-side"

  # Priority: MEDIUM
  @medium @cwe-521
  Scenario: Weak Password Policy in AuthService
    Given the file "src/main/java/com/example/service/AuthService.java" at line 57
    And the vulnerability type is "Weak Password Requirements"
    When the code "return password != null && password.length() >= 4;"
    Then the risk is "Weak password requirements enable easy brute force attacks"
    And the recommended fix is "Enforce strong password policy: minimum 8 chars, mixed case, numbers, symbols"

  # Priority: MEDIUM
  @medium @cwe-942
  Scenario: CORS Misconfiguration Risk in Web Controllers
    Given the file "src/main/java/com/example/controller/UserController.java" at line 8
    And the vulnerability type is "CORS Misconfiguration"
    When the code "public class UserController extends HttpServlet"
    Then the risk is "Missing CORS headers may allow unauthorized cross-origin requests"
    And the recommended fix is "Configure proper CORS headers with specific allowed origins"

  # Priority: LOW
  @low @cwe-770
  Scenario: Missing Rate Limiting in AuthService
    Given the file "src/main/java/com/example/service/AuthService.java" at line 61
    And the vulnerability type is "Missing Rate Limiting"
    When the code "public void resetPassword(String token, String newPassword)"
    Then the risk is "No rate limiting allows brute force attacks on password reset"
    And the recommended fix is "Implement rate limiting and account lockout mechanisms"

  # Priority: LOW
  @low @cwe-1004
  Scenario: Sensitive Data in toString Method in User Model
    Given the file "src/main/java/com/example/model/User.java" at line 42
    And the vulnerability type is "Information Exposure"
    When the code "return "User{id='" + id + "', name='" + name + "', email='" + email + "', password='" + password + "'}"
    Then the risk is "Password exposed when User objects are printed or logged"
    And the recommended fix is "Exclude sensitive fields from toString() method"