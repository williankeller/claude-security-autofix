package com.example.service;

import java.io.*;
import java.util.Base64;
import java.util.Arrays;
import java.util.List;

public class SerializationService {

    // Whitelist of allowed classes for safe deserialization
    private static final List<String> ALLOWED_CLASSES = Arrays.asList(
        "java.lang.String",
        "java.lang.Integer", 
        "java.lang.Long",
        "java.lang.Double",
        "java.util.ArrayList",
        "java.util.HashMap",
        "com.example.model.SafeDataModel"  // Add your safe model classes here
    );

    // FIXED: Insecure deserialization - Using object input filtering
    public Object deserialize(byte[] data) throws Exception {
        ByteArrayInputStream bis = new ByteArrayInputStream(data);
        SafeObjectInputStream ois = new SafeObjectInputStream(bis);
        return ois.readObject();
    }
    
    // Safe ObjectInputStream that validates class types
    private class SafeObjectInputStream extends ObjectInputStream {
        public SafeObjectInputStream(InputStream in) throws IOException {
            super(in);
        }
        
        @Override
        protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
            String className = desc.getName();
            
            // Check if the class is in our whitelist
            if (!isClassAllowed(className)) {
                throw new SecurityException("Deserialization of class not allowed: " + className);
            }
            
            return super.resolveClass(desc);
        }
        
        private boolean isClassAllowed(String className) {
            // Allow primitive arrays and basic types
            if (className.startsWith("[") || className.startsWith("java.lang.") && 
                (className.endsWith("String") || className.endsWith("Integer") || 
                 className.endsWith("Long") || className.endsWith("Double"))) {
                return true;
            }
            
            return ALLOWED_CLASSES.contains(className);
        }
    }

    // FIXED: Deserializing user-controlled Base64 data with safety checks
    public Object deserializeFromBase64(String base64Data) throws Exception {
        byte[] data = Base64.getDecoder().decode(base64Data);
        return deserialize(data); // Uses the safe deserialize method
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
