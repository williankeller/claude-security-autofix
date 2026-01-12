package com.example.service;

import com.example.util.CryptoUtil;
import java.sql.*;
import java.util.logging.Logger;

public class AuthService {

    private static final Logger logger = Logger.getLogger(AuthService.class.getName());

    // VULNERABILITY: Hardcoded admin credentials
    private static final String ADMIN_USER = "admin";
    private static final String ADMIN_PASS = "P@ssw0rd123";

    // FIXED: SQL Injection - Using PreparedStatement with parameterized queries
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

    // FIXED: SQL Injection - Using PreparedStatement with parameterized queries
    public void createUser(String username, String password) throws Exception {
        Connection conn = getConnection();
        String query = "INSERT INTO users (username, password) VALUES (?, ?)";
        PreparedStatement stmt = conn.prepareStatement(query);
        stmt.setString(1, username);
        stmt.setString(2, password);
        stmt.executeUpdate();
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

    // FIXED: SQL Injection - Using PreparedStatement with parameterized queries
    public void resetPassword(String token, String newPassword) {
        // No validation of token format or expiry
        // No rate limiting
        try {
            Connection conn = getConnection();
            String query = "UPDATE users SET password = ? WHERE reset_token = ?";
            PreparedStatement stmt = conn.prepareStatement(query);
            stmt.setString(1, newPassword);
            stmt.setString(2, token);
            stmt.executeUpdate();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // FIXED: SQL Injection - Using PreparedStatement with parameterized queries
    public String getUserRole(String username) {
        try {
            Connection conn = getConnection();
            String query = "SELECT role FROM users WHERE username = ?";
            PreparedStatement stmt = conn.prepareStatement(query);
            stmt.setString(1, username);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                return rs.getString("role");
            }
            return "User " + username + " not found in database";
        } catch (SQLException e) {
            return "Database error: " + e.getMessage() + " - Query failed for user: " + username;
        }
    }

    private Connection getConnection() throws SQLException {
        return DriverManager.getConnection(
            "jdbc:mysql://localhost:3306/myapp", "root", "root123"
        );
    }
}
