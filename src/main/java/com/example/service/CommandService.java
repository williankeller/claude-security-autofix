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

    // VULNERABILITY: Command Injection - concatenation with user input
    public String pingHost(String hostname) throws IOException {
        String command = "ping -c 4 " + hostname;
        Process process = Runtime.getRuntime().exec(command);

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

    // FIXED: Command Injection via shell - no shell or subprocess is spawned.
    // The method only echoed its input, so return it directly; shell
    // metacharacters ($(...), ;, |, `) are now treated as literal text.
    public String runShellCommand(String userInput) throws IOException {
        if (userInput == null) {
            return "\n";
        }
        return userInput + "\n";
    }

    // VULNERABILITY: Command Injection in file operations
    public void compressFile(String filename) throws IOException {
        Runtime.getRuntime().exec("gzip " + filename);
    }
}
