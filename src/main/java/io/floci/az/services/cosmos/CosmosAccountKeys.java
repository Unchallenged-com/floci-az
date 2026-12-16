package io.floci.az.services.cosmos;

import io.floci.az.core.StoredObject;
import io.floci.core.lifecycle.Resettable;
import io.floci.core.storage.StorageBackend;
import io.floci.core.storage.StorageFactory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The four keys of each Cosmos DB account, the one owner of their values: {@code listKeys},
 * {@code readonlykeys}, {@code listConnectionStrings} and {@code regenerateKey} read and change them, and the data
 * plane asks {@link #signer} which of them signed a master key token.
 *
 * <p>An account's keys are created the first time the management plane asks for them. The primary key is the
 * well-known emulator key ({@link CosmosArmService#EMULATOR_KEY}), so clients configured with it keep working; the
 * secondary and both read-only keys are 512 random bits, the length of the emulator key. Until the keys are created
 * a signature is checked against the emulator key alone, and nothing is stored. Regenerating a key replaces it with
 * 512 random bits and leaves the other three as they are. Keys live in the {@value #STORE} backend, so they follow
 * the global storage mode and a regenerated key survives a restart.
 */
@ApplicationScoped
public class CosmosAccountKeys implements Resettable {

    /** A key, by the {@code keyKind} {@code regenerateKey} names it with, and whether it signs writes. */
    public enum Kind {
        PRIMARY("primary", "primaryMasterKey", false),
        SECONDARY("secondary", "secondaryMasterKey", false),
        PRIMARY_READONLY("primaryReadonly", "primaryReadonlyMasterKey", true),
        SECONDARY_READONLY("secondaryReadonly", "secondaryReadonlyMasterKey", true);

        private final String keyKind;
        private final String property;
        private final boolean readOnly;

        Kind(String keyKind, String property, boolean readOnly) {
            this.keyKind = keyKind;
            this.property = property;
            this.readOnly = readOnly;
        }

        /** The name {@code listKeys} answers the key under. */
        public String property() {
            return property;
        }

        /** Whether the key signs reads only. */
        public boolean readOnly() {
            return readOnly;
        }

        /** The kind {@code keyKind} names, as {@code regenerateKey} spells it; empty for any other value. */
        public static Optional<Kind> of(String keyKind) {
            for (Kind kind : values()) {
                if (kind.keyKind.equals(keyKind)) {
                    return Optional.of(kind);
                }
            }
            return Optional.empty();
        }
    }

    static final String STORE = "cosmos-account-keys";

    private static final int KEY_BYTES = 64;
    private static final String HMAC_SHA256 = "HmacSHA256";

    private final StorageBackend<String, StoredObject> store;
    private final SecureRandom random = new SecureRandom();

    @Inject
    public CosmosAccountKeys(StorageFactory storageFactory) {
        this.store = storageFactory.create(STORE);
    }

    /** The account's four keys in {@link Kind} order, created on first use: call it only for an account that exists. */
    public synchronized Map<Kind, String> keys(String account) {
        Map<String, String> stored = stored(account);
        Map<Kind, String> keys = new LinkedHashMap<>();
        for (Kind kind : Kind.values()) {
            keys.put(kind, stored.get(kind.name()));
        }
        return keys;
    }

    /** Replaces the {@code kind} key with a new random key. Call it only for an account that exists. */
    public synchronized void regenerate(String account, Kind kind) {
        Map<String, String> keys = new HashMap<>(stored(account));
        keys.put(kind.name(), randomKey());
        put(account, keys);
    }

    /** Drops the account's keys, so an account created again under the name gets new ones. */
    public synchronized void forget(String account) {
        store.delete(id(account));
    }

    /**
     * The kind of the account key whose HMAC-SHA256 of {@code payload}, base64-encoded, is {@code signature}, if
     * any; the read-write keys are tried first.
     */
    public Optional<Kind> signer(String account, String payload, String signature) {
        byte[] presented = signature.getBytes(StandardCharsets.UTF_8);
        for (Map.Entry<Kind, String> key : signingKeys(account).entrySet()) {
            byte[] expected = hmac(key.getValue(), payload).getBytes(StandardCharsets.UTF_8);
            if (MessageDigest.isEqual(expected, presented)) {
                return Optional.of(key.getKey());
            }
        }
        return Optional.empty();
    }

    /** The stored keys, or the emulator key as the primary key they would start from, without storing anything. */
    private synchronized Map<Kind, String> signingKeys(String account) {
        Optional<StoredObject> stored = store.get(id(account));
        if (stored.isEmpty()) {
            return Map.of(Kind.PRIMARY, CosmosArmService.EMULATOR_KEY);
        }
        Map<Kind, String> keys = new LinkedHashMap<>();
        for (Kind kind : Kind.values()) {
            keys.put(kind, stored.get().metadata().get(kind.name()));
        }
        return keys;
    }

    @Override
    public synchronized void clear() {
        store.clear();
    }

    private Map<String, String> stored(String account) {
        Optional<StoredObject> stored = store.get(id(account));
        if (stored.isPresent()) {
            return stored.get().metadata();
        }
        Map<String, String> keys = new HashMap<>();
        for (Kind kind : List.of(Kind.values())) {
            keys.put(kind.name(), kind == Kind.PRIMARY ? CosmosArmService.EMULATOR_KEY : randomKey());
        }
        put(account, keys);
        return keys;
    }

    private void put(String account, Map<String, String> keys) {
        store.put(id(account), new StoredObject(id(account), new byte[0], Map.copyOf(keys), Instant.now(), null));
    }

    private String randomKey() {
        byte[] bytes = new byte[KEY_BYTES];
        random.nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static String id(String account) {
        return account.toLowerCase(Locale.ROOT);
    }

    private static String hmac(String base64Key, String payload) {
        try {
            Mac mac = Mac.getInstance(HMAC_SHA256);
            mac.init(new SecretKeySpec(Base64.getDecoder().decode(base64Key), HMAC_SHA256));
            return Base64.getEncoder().encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Unable to compute a Cosmos DB signature", e);
        }
    }
}
