package com.anonsession;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

/**
 * Shared cryptographic signers, mutable test clock, and local HTTP mock server helpers.
 */
final class TestFixtures {

    private TestFixtures() {
    }

    static final class MutableClock extends Clock {
        private final AtomicLong millis;

        MutableClock(long initialMillis) {
            this.millis = new AtomicLong(initialMillis);
        }

        void advanceMillis(long delta) {
            millis.addAndGet(delta);
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis.get());
        }

        @Override
        public long millis() {
            return millis.get();
        }
    }

    static final class MockServer implements AutoCloseable {
        private final HttpServer server;

        MockServer() throws IOException {
            this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            this.server.setExecutor(Executors.newCachedThreadPool());
            this.server.start();
        }

        void handle(String path, HttpHandler handler) {
            server.createContext(path, handler);
        }

        String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    static void sendJson(HttpExchange exchange, int status, Object body) throws IOException {
        sendJson(exchange, status, body, null);
    }

    static void sendJson(HttpExchange exchange, int status, Object body, Map<String, String> headers) throws IOException {
        byte[] bytes = body == null ? new byte[0] : JsonSupport.MAPPER.writeValueAsBytes(body);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        if (headers != null) {
            for (Map.Entry<String, String> e : headers.entrySet()) {
                exchange.getResponseHeaders().add(e.getKey(), e.getValue());
            }
        }
        long contentLength = status == 204 ? -1L : bytes.length;
        exchange.sendResponseHeaders(status, contentLength);
        try (OutputStream os = exchange.getResponseBody()) {
            if (status != 204) {
                os.write(bytes);
            }
        }
    }

    static byte[] readBody(HttpExchange exchange) throws IOException {
        return exchange.getRequestBody().readAllBytes();
    }

    static Map<String, Object> readJsonBody(HttpExchange exchange) throws IOException {
        byte[] raw = readBody(exchange);
        if (raw.length == 0) {
            return Map.of();
        }
        return JsonSupport.MAPPER.readValue(raw, JsonSupport.MAP_TYPE);
    }

    record SignedKeyBundle(JwkKey jwk, KeySigner signer) {
    }

    @FunctionalInterface
    interface KeySigner {
        byte[] sign(byte[] input) throws Exception;
    }

    static SignedKeyBundle generateEs256(String kid) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        ECPublicKey pub = (ECPublicKey) kp.getPublic();
        PrivateKey priv = kp.getPrivate();

        byte[] x = toFixedWidth(pub.getW().getAffineX(), 32);
        byte[] y = toFixedWidth(pub.getW().getAffineY(), 32);
        JwkKey jwk = new JwkKey(
                "EC",
                kid,
                "ES256",
                "sig",
                "P-256",
                JwksVerifier.base64UrlEncode(x),
                JwksVerifier.base64UrlEncode(y),
                null,
                null,
                null);
        KeySigner signer = input -> {
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initSign(priv);
            s.update(input);
            return s.sign();
        };
        return new SignedKeyBundle(jwk, signer);
    }

    static SignedKeyBundle generateRs256(String kid) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        RSAPublicKey pub = (RSAPublicKey) kp.getPublic();
        PrivateKey priv = kp.getPrivate();

        JwkKey jwk = new JwkKey(
                "RSA",
                kid,
                "RS256",
                "sig",
                null,
                null,
                null,
                JwksVerifier.base64UrlEncode(unsignedBytes(pub.getModulus())),
                JwksVerifier.base64UrlEncode(unsignedBytes(pub.getPublicExponent())),
                null);
        KeySigner signer = input -> {
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initSign(priv);
            s.update(input);
            return s.sign();
        };
        return new SignedKeyBundle(jwk, signer);
    }

    static SignedKeyBundle generateMlDsa(String alg, String kid) {
        MLDSAParameters params = "ML-DSA-44".equals(alg)
                ? MLDSAParameters.ml_dsa_44
                : MLDSAParameters.ml_dsa_65;
        MLDSAKeyPairGenerator kpg = new MLDSAKeyPairGenerator();
        kpg.init(new MLDSAKeyGenerationParameters(new SecureRandom(), params));
        AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
        MLDSAPublicKeyParameters pub = (MLDSAPublicKeyParameters) kp.getPublic();
        MLDSAPrivateKeyParameters priv = (MLDSAPrivateKeyParameters) kp.getPrivate();

        JwkKey jwk = new JwkKey(
                "AKP",
                kid,
                alg,
                "sig",
                null,
                null,
                null,
                null,
                null,
                JwksVerifier.base64UrlEncode(pub.getEncoded()));
        KeySigner signer = input -> {
            MLDSASigner s = new MLDSASigner();
            s.init(true, priv);
            s.update(input, 0, input.length);
            return s.generateSignature();
        };
        return new SignedKeyBundle(jwk, signer);
    }

    static String signJwt(String alg, String kid, Map<String, Object> claims, KeySigner signer) throws Exception {
        Map<String, Object> header = new LinkedHashMap<>();
        if (alg != null) {
            header.put("alg", alg);
        }
        if (kid != null) {
            header.put("kid", kid);
        }
        header.put("typ", "JWT");

        String h = JwksVerifier.base64UrlEncode(JsonSupport.MAPPER.writeValueAsBytes(header));
        String p = JwksVerifier.base64UrlEncode(JsonSupport.MAPPER.writeValueAsBytes(claims));
        String signingInput = h + "." + p;
        byte[] sig = signer.sign(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + JwksVerifier.base64UrlEncode(sig);
    }

    static Map<String, Object> defaultAnonClaims(String issuer, String projectId, String sub, long nowSec) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer);
        claims.put("sub", sub);
        claims.put("aud", projectId);
        claims.put("iat", nowSec - 10);
        claims.put("exp", nowSec + 600);
        claims.put("jti", "tok_test_123");
        claims.put("anon", true);
        claims.put("sid", "rfs_test_123");
        claims.put("ctx", Map.of("role", "guest", "tier", 1));
        return claims;
    }

    private static byte[] toFixedWidth(BigInteger v, int width) {
        byte[] raw = unsignedBytes(v);
        if (raw.length == width) {
            return raw;
        }
        byte[] out = new byte[width];
        System.arraycopy(raw, 0, out, width - raw.length, raw.length);
        return out;
    }

    private static byte[] unsignedBytes(BigInteger v) {
        byte[] raw = v.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] stripped = new byte[raw.length - 1];
            System.arraycopy(raw, 1, stripped, 0, stripped.length);
            return stripped;
        }
        return raw;
    }
}
