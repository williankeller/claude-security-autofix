package com.example.service;

public class EmailService {
    
    // SECURITY FIX: Use environment variables for SMTP credentials
    private static final String SMTP_USER = System.getenv("SMTP_USER");
    private static final String SMTP_PASS = System.getenv("SMTP_PASS");
    
    // SECURITY FIX: Sanitize input to prevent email header injection
    public void sendEmail(String to, String subject, String body) {
        // Sanitize inputs by removing CRLF characters that could be used for injection
        String sanitizedTo = sanitizeEmailInput(to);
        String sanitizedSubject = sanitizeEmailInput(subject);
        
        String headers = "To: " + sanitizedTo + "\r\nSubject: " + sanitizedSubject;
        // Send email with headers...
    }
    
    private String sanitizeEmailInput(String input) {
        if (input == null) {
            return "";
        }
        // Remove CRLF characters to prevent header injection
        return input.replaceAll("[\r\n]", "");
    }
}
