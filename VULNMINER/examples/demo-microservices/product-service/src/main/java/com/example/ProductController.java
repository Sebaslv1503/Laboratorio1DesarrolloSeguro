package com.example;

import java.sql.ResultSet;
import java.sql.Statement;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProductController {
    private final Statement statement;

    public ProductController(Statement statement) {
        this.statement = statement;
    }

    @GetMapping("/products")
    public String find(@RequestParam String name) throws Exception {
        ResultSet rows = statement.executeQuery("SELECT * FROM products WHERE name = '" + name + "'");
        return rows.next() ? rows.getString("name") : "";
    }
}
