package com.example;

import java.sql.ResultSet;
import java.sql.Statement;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Controller {
    private final Statement statement;

    public Controller(Statement statement) {
        this.statement = statement;
    }

    @GetMapping("/search")
    public String search(@RequestParam String name) throws Exception {
        ResultSet rows = statement.executeQuery("SELECT * FROM items WHERE name = '" + name + "'");
        return rows.next() ? rows.getString("name") : "";
    }
}
