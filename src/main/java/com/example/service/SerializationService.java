package com.example.service;

import java.io.*;
import java.util.Base64;

public class SerializationService {

    // FIXED: Insecure deserialization - added validation and whitelist filtering
    public Object deserialize(byte[] data) throws Exception {
        ByteArrayInputStream bis = new ByteArrayInputStream(data);
        ObjectInputStream ois = new ObjectInputStream(bis) {
            @Override
            protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
                // Whitelist of allowed classes for deserialization
                String className = desc.getName();
                if (className.equals("java.lang.String") ||
                    className.equals("java.lang.Integer") ||
                    className.equals("java.util.ArrayList") ||
                    className.equals("java.util.HashMap") ||
                    className.startsWith("com.example.model.")) {
                    return super.resolveClass(desc);
                }
                throw new SecurityException("Deserialization of class " + className + " is not allowed");
            }
        };
        return ois.readObject();
    }

    // VULNERABILITY: Deserializing user-controlled Base64 data
    public Object deserializeFromBase64(String base64Data) throws Exception {
        byte[] data = Base64.getDecoder().decode(base64Data);
        ByteArrayInputStream bis = new ByteArrayInputStream(data);
        ObjectInputStream ois = new ObjectInputStream(bis);
        return ois.readObject();
    }

    // VULNERABILITY: Deserializing from file without validation
    public Object loadObject(String filepath) throws Exception {
        FileInputStream fis = new FileInputStream(filepath);
        ObjectInputStream ois = new ObjectInputStream(fis);
        Object obj = ois.readObject();
        ois.close();
        return obj;
    }

    // VULNERABILITY: Deserializing from network stream
    public Object receiveObject(InputStream networkStream) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(networkStream);
        return ois.readObject();
    }

    public byte[] serialize(Object obj) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        return bos.toByteArray();
    }

    public String serializeToBase64(Object obj) throws Exception {
        byte[] data = serialize(obj);
        return Base64.getEncoder().encodeToString(data);
    }
}
