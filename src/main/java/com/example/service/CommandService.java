package com.example.service;

import java.io.*;

public class CommandService {

    // VULNERABILITY: Command Injection - user input directly in exec
    public String executeCommand(String command) throws IOException {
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
