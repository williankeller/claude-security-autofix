package com.example.service;

import com.example.util.CryptoUtil;
import java.sql.*;
import java.util.logging.Logger;

public class AuthService {

    private static final Logger logger = Logger.getLogger(AuthService.class.getName());

    // VULNERABILITY: Hardcoded admin credentials
    private static final String ADMIN_USER = "admin";
    private static final String ADMIN_PASS = "P@ssw0rd123";

    // FIXED: SQL Injection - using PreparedStatement with parameterized query
    public boolean authenticate(String username, String password) {
        try {
            Connection conn = getConnection();
            String query = "SELECT * FROM users WHERE username = ? AND password = ?";
            PreparedStatement stmt = conn.prepareStatement(query);
            stmt.setString(1, username);
            stmt.setString(2, password);
            ResultSet rs = stmt.executeQuery();
            return rs.next();
        } catch (Exception e) {
            // VULNERABILITY: Exposing stack trace
            e.printStackTrace();
            return false;
        }
    }

    // VULNERABILITY: Timing attack - different response times for valid/invalid users
    public boolean checkCredentials(String username, String password) {
        if (ADMIN_USER.equals(username)) {
            return ADMIN_PASS.equals(password);
        }
        return false;
    }

    // VULNERABILITY: Password stored in plain text
    public void createUser(String username, String password) throws Exception {
        Connection conn = getConnection();
        String query = "INSERT INTO users (username, password) VALUES ('" +
                      username + "', '" + password + "')";
        Statement stmt = conn.createStatement();
        stmt.executeUpdate(query);
    }

    // VULNERABILITY: Logging sensitive information
    public void logLoginAttempt(String username, String password, boolean success) {
        logger.info("Login attempt - User: " + username + ", Password: " + password +
                   ", Success: " + success);
    }

    // VULNERABILITY: Weak password validation
    public boolean isPasswordValid(String password) {
        return password != null && password.length() >= 4;
    }

    // VULNERABILITY: No rate limiting on password reset
    public void resetPassword(String token, String newPassword) {
        // No validation of token format or expiry
        // No rate limiting
        try {
            Connection conn = getConnection();
            String query = "UPDATE users SET password = '" + newPassword +
                          "' WHERE reset_token = '" + token + "'";
            Statement stmt = conn.createStatement();
            stmt.executeUpdate(query);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // VULNERABILITY: Information disclosure in error messages
    public String getUserRole(String username) {
        try {
            Connection conn = getConnection();
            String query = "SELECT role FROM users WHERE username = '" + username + "'";
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(query);
            if (rs.next()) {
                return rs.getString("role");
            }
            return "User " + username + " not found in database";
        } catch (SQLException e) {
            return "Database error: " + e.getMessage() + " - Query failed for user: " + username;
        }
    }

    // FIXED: Hardcoded credentials - using environment variables
    private Connection getConnection() throws SQLException {
        String dbUrl = System.getenv("DB_URL");
        String dbUser = System.getenv("DB_USER");
        String dbPassword = System.getenv("DB_PASSWORD");
        
        // Fallback values for development (should be removed in production)
        if (dbUrl == null) dbUrl = "jdbc:mysql://localhost:3306/myapp";
        if (dbUser == null) dbUser = "root";
        if (dbPassword == null) dbPassword = "root123";
        
        return DriverManager.getConnection(dbUrl, dbUser, dbPassword);
    }
}
