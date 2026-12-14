package io.canis.jpaw;

import io.canis.jpaw.client.JpawClient;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;

/** A small console for trying the client against a separately running CANIS server. */
public final class JpawConsole {

    private JpawConsole() {}

    static void main(String[] args) throws IOException {
        try (JpawClient client = new JpawClient()) {
            BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            System.out.println("Connected to CANIS. Type help for commands.");

            while (true) {
                System.out.print("canis> ");
                String line = input.readLine();
                if (line == null) {
                    break;
                }

                String[] command = line.trim().split("\\s+", 2);
                String action = command[0].toLowerCase(Locale.ROOT);
                if (action.equals("quit") || action.equals("exit")) {
                    break;
                }

                try {
                    switch (action) {
                        case "help" -> System.out.println("health, version, set NAME, get NAME, delete NAME, quit");
                        case "health" -> System.out.println(client.health());
                        case "version" -> System.out.println(client.protocolVersion());
                        case "set" -> System.out.println(client.set(name(command)));
                        case "get" -> {
                            var output = client.get(name(command))
                                    .map(key -> Base64.getEncoder().encodeToString(key.getEncoded()))
                                    .orElse("Key not found");
                            System.out.println(output);
                        }
                        case "delete" -> System.out.println(client.delete(name(command)));
                        default -> System.out.println("Unknown command. Type help for commands.");
                    }
                } catch (IOException | IllegalArgumentException e) {
                    System.out.println("Command failed: " + e.getMessage());
                }
            }
        }
    }

    private static String name(String[] command) {
        if (command.length < 2 || command[1].isBlank()) {
            throw new IllegalArgumentException("Enter a service name, for example: set demo");
        }
        return command[1];
    }
}
