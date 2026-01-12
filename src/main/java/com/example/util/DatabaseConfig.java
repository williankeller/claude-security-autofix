package com.example.util;

import java.sql.*;

public class DatabaseConfig {

    // VULNERABILITY: Hardcoded database credentials
    private static final String DB_URL = "jdbc:mysql://localhost:3306/myapp";
    private static final String DB_USER = "admin";
    private static final String DB_PASSWORD = "admin123!@#";

    // VULNERABILITY: Hardcoded API keys
    private static final String API_KEY = "sk-1234567890abcdef";
    private static final String AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
    private static final String AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    private static Connection connection;

    public static Connection getConnection() throws SQLException {
        if (connection == null || connection.isClosed()) {
            connection = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
        }
        return connection;
    }

    // VULNERABILITY: Credentials in log output
    public static void logConnectionInfo() {
        System.out.println("Connecting to: " + DB_URL);
        System.out.println("User: " + DB_USER);
        System.out.println("Password: " + DB_PASSWORD);
    }

    public static String getApiKey() {
        return API_KEY;
    }

    public static String getAwsAccessKey() {
        return AWS_ACCESS_KEY;
    }

    public static String getAwsSecretKey() {
        return AWS_SECRET_KEY;
    }
}
