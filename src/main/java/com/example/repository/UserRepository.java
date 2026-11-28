package com.example.repository;

import com.example.model.User;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

public class UserRepository {

    // Allow-list of columns permitted in ORDER BY (identifiers cannot be bound as parameters)
    private static final Set<String> SORTABLE_COLUMNS = Set.of("id", "name", "email");

    private Connection connection;

    public UserRepository(Connection connection) {
        this.connection = connection;
    }

    // FIXED: SQL Injection - Using PreparedStatement with parameterized queries
    public User findById(String userId) throws SQLException {
        String query = "SELECT * FROM users WHERE id = ?";
        try (PreparedStatement stmt = connection.prepareStatement(query)) {
            stmt.setString(1, userId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return mapResultSetToUser(rs);
                }
            }
        }
        return null;
    }

    // FIXED: SQL Injection - LIKE pattern bound as a parameter
    public List<User> searchByName(String name) throws SQLException {
        List<User> users = new ArrayList<>();
        String query = "SELECT * FROM users WHERE name LIKE ?";
        try (PreparedStatement stmt = connection.prepareStatement(query)) {
            stmt.setString(1, "%" + name + "%");
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    users.add(mapResultSetToUser(rs));
                }
            }
        }
        return users;
    }

    // FIXED: SQL Injection in delete - Using PreparedStatement
    public void deleteUser(String userId) throws SQLException {
        String query = "DELETE FROM users WHERE id = ?";
        try (PreparedStatement stmt = connection.prepareStatement(query)) {
            stmt.setString(1, userId);
            stmt.executeUpdate();
        }
    }

    // FIXED: SQL Injection with ORDER BY - column validated against an allow-list
    public List<User> findAllSorted(String sortColumn) throws SQLException {
        if (sortColumn == null || !SORTABLE_COLUMNS.contains(sortColumn)) {
            throw new IllegalArgumentException("Invalid sort column: " + sortColumn);
        }
        List<User> users = new ArrayList<>();
        String query = "SELECT * FROM users ORDER BY " + sortColumn;
        try (PreparedStatement stmt = connection.prepareStatement(query);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                users.add(mapResultSetToUser(rs));
            }
        }
        return users;
    }

    private User mapResultSetToUser(ResultSet rs) throws SQLException {
        User user = new User();
        user.setId(rs.getString("id"));
        user.setName(rs.getString("name"));
        user.setEmail(rs.getString("email"));
        user.setPassword(rs.getString("password"));
        return user;
    }
}
