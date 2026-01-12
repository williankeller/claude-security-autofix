package com.example.service;

public class EmailService {
    
    // VULNERABILITY: Hardcoded SMTP credentials
    private static final String SMTP_USER = "admin@company.com";
    private static final String SMTP_PASS = "smtp_password_123";
    
    // VULNERABILITY: Email header injection
    public void sendEmail(String to, String subject, String body) {
        String headers = "To: " + to + "\r\nSubject: " + subject;
        // Send email with headers...
    }
}
