import java.security.SecureRandom;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

class Parameters {
    SecretKey key;
    GCMParameterSpec params;

    void reuse(String material) {
        byte[] bytes = material.getBytes();
        key = new SecretKeySpec(bytes, "AES");
        params = new GCMParameterSpec(128, bytes);
    }

    void fresh(byte[] keyBytes, SecureRandom random) {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        key = new SecretKeySpec(keyBytes, "AES");
        params = new GCMParameterSpec(128, nonce);
    }
}
