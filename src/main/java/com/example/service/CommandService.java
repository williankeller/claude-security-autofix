package com.example.service;

import java.io.*;

public class CommandService {

    // FIXED: Command Injection - Using ProcessBuilder with input validation
    public String executeCommand(String command) throws IOException {
        // Security fix: Reject potentially dangerous commands and use ProcessBuilder
        if (command == null || command.trim().isEmpty()) {
            throw new IllegalArgumentException("Command cannot be null or empty");
        }
        
        // Whitelist only safe commands - reject everything else
        String[] allowedCommands = {"ls", "pwd", "whoami", "date"};
        String baseCommand = command.trim().split("\\s+")[0];
        boolean isAllowed = false;
        for (String allowed : allowedCommands) {
            if (allowed.equals(baseCommand)) {
                isAllowed = true;
                break;
            }
        }
        
        if (!isAllowed) {
            throw new SecurityException("Command not allowed: " + baseCommand);
        }
        
        // Use ProcessBuilder for safer command execution
        ProcessBuilder pb = new ProcessBuilder(command.trim().split("\\s+"));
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

    // FIXED: Command Injection - Using ProcessBuilder with input validation
    public String pingHost(String hostname) throws IOException {
        // Security fix: Validate hostname and use ProcessBuilder
        if (hostname == null || hostname.trim().isEmpty()) {
            throw new IllegalArgumentException("Hostname cannot be null or empty");
        }
        
        // Basic validation - only allow alphanumeric characters, dots, and hyphens
        if (!hostname.matches("^[a-zA-Z0-9.-]+$")) {
            throw new SecurityException("Invalid hostname format: " + hostname);
        }
        
        // Use ProcessBuilder for safer command execution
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
