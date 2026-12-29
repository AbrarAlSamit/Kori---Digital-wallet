import java.io.*;
import java.nio.file.*;
import java.util.*;

// This class handles database (csv files) interaction


public class UserStore {
    private final Path file = Path.of("users.csv");

    // first row holds the column headers
    private Map<String, String> find(String username) throws IOException {
        if (!Files.exists(file)) return null;
        List<String> lines = Files.readAllLines(file);
        if (lines.isEmpty()) return null;

        String[] header = lines.get(0).split(",");
        for (String line : lines.subList(1, lines.size())) {
            String[] values = line.split(",", -1);   // -1 keeps empty fields

            Map<String, String> user = new HashMap<>();
            for (int i = 0; i < header.length && i < values.length; i++)
                user.put(header[i], values[i]);

            if (username.equals(user.get("username"))) return user;
        }
        return null;
    }

    public synchronized boolean register(String username, String password) throws IOException {
        if (!username.matches("\\w+") || password.isEmpty()
                || password.contains(",")
                || password.contains("\n") || password.contains("\r")
                || find(username) != null) {
            System.out.println("Invalid new user");
            return false;
        }

        // create the header if the file is missing or empty
        if (!Files.exists(file) || Files.size(file) == 0)
            Files.writeString(file, "username,password" + System.lineSeparator());

        String content = Files.readString(file);
        String[] header = content.lines().findFirst().orElseThrow().split(",");

        Map<String, String> user = Map.of("username", username, "password", password);
        List<String> values = new ArrayList<>();
        for (String column : header)
            values.add(user.getOrDefault(column, ""));

        // don't glue the new user onto an unfinished last line
        String prefix = content.endsWith("\n") ? "" : System.lineSeparator();

        Files.writeString(file, prefix + String.join(",", values) + System.lineSeparator(),
                StandardOpenOption.APPEND);
        return true;
    }

    public synchronized boolean validate(String username, String password) throws IOException {
        Map<String, String> user = find(username);
        return user != null && !password.isEmpty()
                && password.equals(user.get("password"));
    }
}