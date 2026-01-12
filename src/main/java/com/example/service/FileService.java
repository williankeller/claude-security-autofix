package com.example.service;

import java.io.*;
import java.nio.file.*;

public class FileService {

    private static final String BASE_DIR = "/var/app/uploads";

    // VULNERABILITY: Path Traversal - no validation of user input
    public String readFile(String filename) throws IOException {
        File file = new File(BASE_DIR + "/" + filename);
        return new String(Files.readAllBytes(file.toPath()));
    }

    // VULNERABILITY: Path Traversal in file write
    public void writeFile(String filename, String content) throws IOException {
        File file = new File(BASE_DIR + "/" + filename);
        Files.write(file.toPath(), content.getBytes());
    }

    // VULNERABILITY: Path Traversal - user controls directory
    public void copyFile(String sourceDir, String filename, String destDir) throws IOException {
        Path source = Paths.get(sourceDir, filename);
        Path dest = Paths.get(destDir, filename);
        Files.copy(source, dest, StandardCopyOption.REPLACE_EXISTING);
    }

    // VULNERABILITY: Arbitrary file deletion
    public boolean deleteFile(String filepath) {
        File file = new File(filepath);
        return file.delete();
    }

    // VULNERABILITY: Directory listing without restrictions
    public String[] listFiles(String directory) {
        File dir = new File(directory);
        return dir.list();
    }
}
