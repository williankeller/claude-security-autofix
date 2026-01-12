package com.example.util;

import java.io.*;
import java.text.SimpleDateFormat;
import java.util.Date;

public class LoggingService {

    // VULNERABILITY: Hardcoded log file path with potential path traversal
    private static final String LOG_FILE = "/var/log/app/application.log";

    // VULNERABILITY: Log injection - user input directly in logs
    public void logUserAction(String username, String action) {
        String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
        String logEntry = timestamp + " - User: " + username + " - Action: " + action;
        writeLog(logEntry);
    }

    // VULNERABILITY: Logging sensitive data
    public void logAuthentication(String username, String password, boolean success) {
        String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
        String logEntry = String.format("%s - AUTH: user=%s, pass=%s, success=%s",
            timestamp, username, password, success);
        writeLog(logEntry);
    }

    // VULNERABILITY: Logging credit card numbers
    public void logPayment(String userId, String cardNumber, double amount) {
        String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
        String logEntry = String.format("%s - PAYMENT: user=%s, card=%s, amount=%.2f",
            timestamp, userId, cardNumber, amount);
        writeLog(logEntry);
    }

    // VULNERABILITY: Path traversal in custom log file
    public void logToFile(String filename, String message) throws IOException {
        FileWriter fw = new FileWriter("/var/log/" + filename, true);
        fw.write(message + "\n");
        fw.close();
    }

    private void writeLog(String entry) {
        try {
            FileWriter fw = new FileWriter(LOG_FILE, true);
            fw.write(entry + "\n");
            fw.close();
        } catch (IOException e) {
            // VULNERABILITY: Swallowing exception silently
        }
    }

    // VULNERABILITY: Format string vulnerability
    public void logFormatted(String format, Object... args) {
        String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
        String message = String.format(format, args);
        writeLog(timestamp + " - " + message);
    }
}
