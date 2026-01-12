package com.example.service;

import java.io.*;

public class CommandService {

    // FIXED: Command Injection - using ProcessBuilder with allowlist and validation
    public String executeCommand(String command) throws IOException, SecurityException {
        // Command allowlist - only allow safe commands
        String[] allowedCommands = {"ls", "pwd", "date", "whoami", "id"};
        String[] parts = command.trim().split("\\s+");
        
        if (parts.length == 0) {
            throw new SecurityException("Empty command not allowed");
        }
        
        String baseCommand = parts[0];
        boolean isAllowed = false;
        for (String allowed : allowedCommands) {
            if (allowed.equals(baseCommand)) {
                isAllowed = true;
                break;
            }
        }
        
        if (!isAllowed) {
            throw new SecurityException("Command not in allowlist: " + baseCommand);
        }
        
        // Use ProcessBuilder for safer command execution
        ProcessBuilder pb = new ProcessBuilder(parts);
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
