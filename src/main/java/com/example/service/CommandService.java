package com.example.service;

import java.io.*;

public class CommandService {

    // FIXED: Command Injection - Use ProcessBuilder with argument validation
    public String executeCommand(String command) throws IOException {
        // Validate command against whitelist of allowed commands
        String[] allowedCommands = {"ls", "date", "whoami", "pwd"};
        boolean isAllowed = false;
        for (String allowed : allowedCommands) {
            if (command.equals(allowed)) {
                isAllowed = true;
                break;
            }
        }
        
        if (!isAllowed) {
            throw new SecurityException("Command not allowed: " + command);
        }
        
        ProcessBuilder pb = new ProcessBuilder(command);
        Process process = pb.start();
        BufferedReader reader = new BufferedReader(
            new InputStreamReader(process.getInputStream())
        );

        StringBuilder output = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            output.append(line).append("\n");
        }
        return output.toString();
    }

    // FIXED: Command Injection - Use ProcessBuilder with argument separation
    public String pingHost(String hostname) throws IOException {
        // Validate hostname format (basic validation)
        if (hostname == null || !hostname.matches("^[a-zA-Z0-9.-]+$")) {
            throw new IllegalArgumentException("Invalid hostname format");
        }
        
        ProcessBuilder pb = new ProcessBuilder("ping", "-c", "4", hostname);
        Process process = pb.start();

        BufferedReader reader = new BufferedReader(
            new InputStreamReader(process.getInputStream())
        );

        StringBuilder output = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            output.append(line).append("\n");
        }
        return output.toString();
    }

    // VULNERABILITY: Command Injection via shell
    public String runShellCommand(String userInput) throws IOException {
        String[] cmd = {"/bin/sh", "-c", "echo " + userInput};
        Process process = Runtime.getRuntime().exec(cmd);

        BufferedReader reader = new BufferedReader(
            new InputStreamReader(process.getInputStream())
        );

        StringBuilder output = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            output.append(line).append("\n");
        }
        return output.toString();
    }

    // VULNERABILITY: Command Injection in file operations
    public void compressFile(String filename) throws IOException {
        Runtime.getRuntime().exec("gzip " + filename);
    }
}
