package com.example.repository;

import com.example.model.User;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class UserRepository {

    private Connection connection;

    public UserRepository(Connection connection) {
        this.connection = connection;
    }

    // FIXED: SQL Injection - using PreparedStatement with parameterized query
    public User findById(String userId) throws SQLException {
        String query = "SELECT * FROM users WHERE id = ?";
        PreparedStatement pstmt = connection.prepareStatement(query);
        pstmt.setString(1, userId);
        ResultSet rs = pstmt.executeQuery();

        if (rs.next()) {
            return mapResultSetToUser(rs);
        }
        return null;
    }

    // VULNERABILITY: SQL Injection - another example
    public List<User> searchByName(String name) throws SQLException {
        List<User> users = new ArrayList<>();
        String query = "SELECT * FROM users WHERE name LIKE '%" + name + "%'";
        Statement stmt = connection.createStatement();
        ResultSet rs = stmt.executeQuery(query);

        while (rs.next()) {
            users.add(mapResultSetToUser(rs));
        }
        return users;
    }

    // VULNERABILITY: SQL Injection in delete
    public void deleteUser(String userId) throws SQLException {
        String query = "DELETE FROM users WHERE id = " + userId;
        Statement stmt = connection.createStatement();
        stmt.executeUpdate(query);
    }

    // VULNERABILITY: SQL Injection with ORDER BY
    public List<User> findAllSorted(String sortColumn) throws SQLException {
        List<User> users = new ArrayList<>();
        String query = "SELECT * FROM users ORDER BY " + sortColumn;
        Statement stmt = connection.createStatement();
        ResultSet rs = stmt.executeQuery(query);

        while (rs.next()) {
            users.add(mapResultSetToUser(rs));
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
