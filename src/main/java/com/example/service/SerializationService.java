package com.example.service;

import java.io.*;
import java.util.Base64;
import java.util.Set;
import java.util.HashSet;

public class SerializationService {

    // Whitelist of allowed classes for deserialization
    private static final Set<String> ALLOWED_CLASSES = new HashSet<>();
    static {
        ALLOWED_CLASSES.add("java.lang.String");
        ALLOWED_CLASSES.add("java.lang.Integer");
        ALLOWED_CLASSES.add("java.lang.Long");
        ALLOWED_CLASSES.add("java.util.HashMap");
        ALLOWED_CLASSES.add("java.util.ArrayList");
        ALLOWED_CLASSES.add("com.example.model.User");
    }

    // FIXED: Insecure deserialization - Added type validation using custom ObjectInputStream
    public Object deserialize(byte[] data) throws Exception {
        ByteArrayInputStream bis = new ByteArrayInputStream(data);
        ValidatingObjectInputStream ois = new ValidatingObjectInputStream(bis);
        return ois.readObject();
    }
    
    // Custom ObjectInputStream that validates class types before deserialization
    private class ValidatingObjectInputStream extends ObjectInputStream {
        public ValidatingObjectInputStream(InputStream in) throws IOException {
            super(in);
        }
        
        @Override
        protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
            String className = desc.getName();
            if (!ALLOWED_CLASSES.contains(className)) {
                throw new SecurityException("Deserialization of class not allowed: " + className);
            }
            return super.resolveClass(desc);
        }
    }

    // FIXED: Deserializing user-controlled Base64 data - Now uses validation
    public Object deserializeFromBase64(String base64Data) throws Exception {
        byte[] data = Base64.getDecoder().decode(base64Data);
        return deserialize(data); // Use the secure deserialize method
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
