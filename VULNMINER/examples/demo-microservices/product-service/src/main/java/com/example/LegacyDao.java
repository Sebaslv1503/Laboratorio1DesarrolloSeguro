package com.example;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public class LegacyDao {
    public String find(Connection connection, String id) throws Exception {
        Statement statement = connection.createStatement();
        ResultSet rows = statement.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
        return rows.next() ? rows.getString("name") : "";
    }
}
