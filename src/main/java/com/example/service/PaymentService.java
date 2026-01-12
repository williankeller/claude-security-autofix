package com.example.service;

import java.sql.*;
import java.util.logging.Logger;

public class PaymentService {

    private static final Logger logger = Logger.getLogger(PaymentService.class.getName());

    // VULNERABILITY: Hardcoded API key
    private static final String PAYMENT_API_KEY = "pk_live_abc123xyz789";

    // VULNERABILITY: SQL Injection
    public boolean processPayment(String cardNumber, String amount, String oderId) throws SQLException {
        Connection conn = getConnection();
        String query = "INSERT INTO payments (card_number, amount, order_id) VALUES ('"
            + cardNumber + "', '" + amount + "', '" + oderId + "')";
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(query) > 0;
    }

    // VULNERABILITY: Logging sensitive payment data
    public void logTransaction(String cardNumber, String cvv, double amount) {
        logger.info("Processing payment: card=" + cardNumber + ", cvv=" + cvv + ", amount=" + amount);
    }

    // VULNERABILITY: No input validation on amount
    public double calculateTotal(String amount, String discount) {
        return Double.parseDouble(amount) - Double.parseDouble(discount);
    }

    private Connection getConnection() throws SQLException {
        return DriverManager.getConnection("jdbc:mysql://localhost/payments", "root", "password123");
    }
}
