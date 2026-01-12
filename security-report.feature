Feature: Security Assessment Report
  As a security engineer
  I want to identify and prioritize security vulnerabilities
  So that they can be remediated systematically

  # Priority: CRITICAL
  @critical @cwe-798
  Scenario: Hardcoded SMTP Credentials
    Given the file "src/main/java/com/example/service/EmailService.java" at line 6
    And the vulnerability type is "Hardcoded Credentials"
    When the code "private static final String SMTP_USER = \"admin@company.com\""
    Then the risk is "Exposes sensitive authentication credentials in source code, allowing unauthorized access to SMTP services"
    And the recommended fix is "Use environment variables or secure configuration management to store credentials externally"

  # Priority: CRITICAL
  @critical @cwe-79
  Scenario: Email Header Injection Vulnerability
    Given the file "src/main/java/com/example/service/EmailService.java" at line 11
    And the vulnerability type is "Email Header Injection"
    When the code "String headers = \"To: \" + to + \"\\r\\nSubject: \" + subject"
    Then the risk is "Allows attackers to inject malicious email headers via CRLF injection, potentially leading to email spoofing or spam relay"
    And the recommended fix is "Sanitize input parameters by removing or encoding CRLF characters (\\r\\n) before concatenating into headers"