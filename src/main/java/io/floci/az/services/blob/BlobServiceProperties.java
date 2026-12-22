package io.floci.az.services.blob;

import io.floci.az.core.StoredObject;
import io.floci.az.core.XmlBuilder;
import io.floci.az.core.XmlParser;
import io.floci.core.json.CoreJackson;
import io.floci.core.lifecycle.Resettable;
import io.floci.core.storage.StorageBackend;
import io.floci.core.storage.StorageFactory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Each account's Blob service properties, the one setting that Set and Get Blob Service Properties
 * ({@code ?restype=service&comp=properties}) and ARM's {@code blobServices/default} both read and write, as on Azure.
 *
 * <p>The setting is kept in ARM's shape: the properties ARM's {@code BlobServiceProperties} (2025-08-01) declares,
 * as its last {@code PUT} or the data plane sent them. {@code cors}, {@code defaultServiceVersion},
 * {@code deleteRetentionPolicy} and {@code staticWebsite} are in both planes; the data plane's {@code Logging},
 * {@code HourMetrics} and {@code MinuteMetrics} have no ARM property, are kept beside them, and an ARM {@code PUT}
 * leaves them as they are. Nothing in the properties is enforced: no request is logged, no CORS rule is applied and
 * no deleted blob is retained.
 */
@ApplicationScoped
public class BlobServiceProperties implements Resettable {

    static final String STORE = "blob-service-properties";

    private static final ObjectMapper MAPPER = CoreJackson.isoDateMapperBuilder().build();
    private static final TypeReference<Map<String, Object>> DOCUMENT = new TypeReference<>() {
    };
    private static final String ROOT = "StorageServiceProperties";
    private static final String PROPERTIES = "properties";
    private static final String ANALYTICS = "analytics";
    /** The data plane's root elements that have no ARM property, in the order Get returns them. */
    private static final List<String> ANALYTICS_ELEMENTS = List.of("Logging", "HourMetrics", "MinuteMetrics");
    /** A CORS rule's elements, in the documented order, with their ARM names. */
    private static final Map<String, String> CORS_RULE_ELEMENTS = orderedPairs(
            "AllowedOrigins", "allowedOrigins",
            "AllowedMethods", "allowedMethods",
            "MaxAgeInSeconds", "maxAgeInSeconds",
            "ExposedHeaders", "exposedHeaders",
            "AllowedHeaders", "allowedHeaders");
    private static final Map<String, String> DELETE_RETENTION_ELEMENTS = orderedPairs(
            "Enabled", "enabled",
            "Days", "days",
            "AllowPermanentDelete", "allowPermanentDelete");
    private static final Map<String, String> STATIC_WEBSITE_ELEMENTS = orderedPairs(
            "Enabled", "enabled",
            "IndexDocument", "indexDocument",
            "DefaultIndexDocumentPath", "defaultIndexDocumentPath",
            "ErrorDocument404Path", "errorDocument404Path");

    /** A Set Blob Service Properties body that is not well-formed, or holds a value of the wrong type. */
    public static final class InvalidBodyException extends Exception {

        private final boolean wellFormed;

        InvalidBodyException(String message, boolean wellFormed) {
            super(message);
            this.wellFormed = wellFormed;
        }

        /** True when the XML parsed but a node's value was not in the expected format. */
        public boolean wellFormed() {
            return wellFormed;
        }
    }

    private final StorageBackend<String, StoredObject> store;

    @Inject
    public BlobServiceProperties(StorageFactory storageFactory) {
        this.store = storageFactory.create(STORE);
    }

    /** The account's properties in ARM's shape, empty until either plane sets one. */
    public synchronized Map<String, Object> armProperties(String account) {
        return cast(document(account).get(PROPERTIES));
    }

    /**
     * An ARM {@code PUT}: its {@code properties} replace the ARM properties set before, by either plane, as a PUT
     * does; the data plane's analytics settings stay.
     */
    public synchronized Map<String, Object> replaceArmProperties(String account, Map<String, Object> properties) {
        Map<String, Object> document = document(account);
        document.put(PROPERTIES, new LinkedHashMap<>(properties));
        save(account, document);
        return cast(document.get(PROPERTIES));
    }

    /**
     * Set Blob Service Properties: each root element of the body replaces that setting, and a root element left out
     * keeps it ("If you omit a root element, the existing settings for the service for that functionality are
     * preserved"). A {@code Cors} element with no {@code CorsRule} deletes every rule. Nothing changes when the body
     * is refused.
     */
    public synchronized void applyXml(String account, String body) throws InvalidBodyException {
        List<Node> roots = parse(body);
        Map<String, Object> document = document(account);
        Map<String, Object> properties = cast(document.get(PROPERTIES));
        Map<String, Object> analytics = cast(document.get(ANALYTICS));
        for (Node root : roots) {
            switch (root.name()) {
                case "Logging", "HourMetrics", "MinuteMetrics" -> analytics.put(root.name(), root.toMap());
                case "Cors" -> properties.put("cors", corsFromXml(root));
                case "DefaultServiceVersion" -> properties.put("defaultServiceVersion", root.text().strip());
                case "DeleteRetentionPolicy" ->
                        properties.put("deleteRetentionPolicy", objectFromXml(root, DELETE_RETENTION_ELEMENTS));
                case "StaticWebsite" -> properties.put("staticWebsite", objectFromXml(root, STATIC_WEBSITE_ELEMENTS));
                default -> {
                    // An element Azure does not document for the Blob service (such as the 2012-02-12 Metrics) is
                    // ignored rather than refused: no reference says what Azure answers to it.
                }
            }
        }
        document.put(PROPERTIES, properties);
        document.put(ANALYTICS, analytics);
        save(account, document);
    }

    /**
     * Get Blob Service Properties: every root element of the response body of version 2019-12-12 and later, with
     * what either plane set, or Azure's defaults (analytics off, no CORS rule, soft delete and static website
     * disabled); {@code DefaultServiceVersion} only once it is set.
     */
    public synchronized String toXml(String account) {
        Map<String, Object> document = document(account);
        Map<String, Object> properties = cast(document.get(PROPERTIES));
        Map<String, Object> analytics = cast(document.get(ANALYTICS));
        XmlBuilder xml = new XmlBuilder().start(ROOT);
        for (String element : ANALYTICS_ELEMENTS) {
            Object stored = analytics.get(element);
            if (stored instanceof Map<?, ?> map) {
                xml.start(element);
                writeMap(xml, cast(map));
                xml.end(element);
            } else {
                writeDefaultAnalytics(xml, element);
            }
        }
        xml.start("Cors");
        for (Object rule : corsRules(properties)) {
            Map<String, Object> fields = cast(rule);
            xml.start("CorsRule");
            CORS_RULE_ELEMENTS.forEach((element, property) -> xml.elem(element, corsValue(fields.get(property))));
            xml.end("CorsRule");
        }
        xml.end("Cors");
        Object version = properties.get("defaultServiceVersion");
        if (version != null) {
            xml.elem("DefaultServiceVersion", String.valueOf(version));
        }
        writeObject(xml, "DeleteRetentionPolicy", properties.get("deleteRetentionPolicy"), DELETE_RETENTION_ELEMENTS);
        writeObject(xml, "StaticWebsite", properties.get("staticWebsite"), STATIC_WEBSITE_ELEMENTS);
        return xml.end(ROOT).build();
    }

    /** Drops the account's properties, so an account created again under the name starts from the defaults. */
    public synchronized void forget(String account) {
        store.delete(id(account));
    }

    @Override
    public synchronized void clear() {
        store.clear();
    }

    private Map<String, Object> document(String account) {
        Optional<StoredObject> stored = store.get(id(account));
        Map<String, Object> document = new LinkedHashMap<>();
        if (stored.isPresent()) {
            try {
                document.putAll(MAPPER.readValue(stored.get().data(), DOCUMENT));
            } catch (JacksonException e) {
                throw new IllegalStateException("Unreadable Blob service properties for " + account, e);
            }
        }
        document.put(PROPERTIES, new LinkedHashMap<>(cast(document.get(PROPERTIES))));
        document.put(ANALYTICS, new LinkedHashMap<>(cast(document.get(ANALYTICS))));
        return document;
    }

    private void save(String account, Map<String, Object> document) {
        store.put(id(account), new StoredObject(id(account), MAPPER.writeValueAsBytes(document), Map.of(),
                Instant.now(), null));
    }

    private static String id(String account) {
        return account.toLowerCase(Locale.ROOT);
    }

    private static Map<String, Object> corsFromXml(Node cors) throws InvalidBodyException {
        List<Map<String, Object>> rules = new ArrayList<>();
        for (Node rule : cors.children()) {
            if (!"CorsRule".equals(rule.name())) {
                continue;
            }
            Map<String, Object> fields = new LinkedHashMap<>();
            for (Map.Entry<String, String> element : CORS_RULE_ELEMENTS.entrySet()) {
                Optional<Node> child = rule.child(element.getKey());
                if (child.isEmpty()) {
                    continue;
                }
                String text = child.get().text().strip();
                fields.put(element.getValue(), "MaxAgeInSeconds".equals(element.getKey())
                        ? integer(text)
                        : Arrays.stream(text.split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList());
            }
            rules.add(fields);
        }
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("corsRules", rules);
        return value;
    }

    private static Map<String, Object> objectFromXml(Node node, Map<String, String> elements)
            throws InvalidBodyException {
        Map<String, Object> value = new LinkedHashMap<>();
        for (Map.Entry<String, String> element : elements.entrySet()) {
            Optional<Node> child = node.child(element.getKey());
            if (child.isEmpty()) {
                continue;
            }
            String text = child.get().text().strip();
            value.put(element.getValue(), switch (element.getKey()) {
                case "Enabled", "AllowPermanentDelete" -> bool(text);
                case "Days" -> integer(text);
                default -> text;
            });
        }
        return value;
    }

    private static List<?> corsRules(Map<String, Object> properties) {
        if (properties.get("cors") instanceof Map<?, ?> cors && cors.get("corsRules") instanceof List<?> rules) {
            return rules;
        }
        return List.of();
    }

    private static String corsValue(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof List<?> list) {
            return String.join(",", list.stream().map(String::valueOf).toList());
        }
        return String.valueOf(value);
    }

    private static void writeObject(XmlBuilder xml, String element, Object stored, Map<String, String> elements) {
        Map<String, Object> value = stored instanceof Map<?, ?> map ? cast(map) : Map.of("enabled", false);
        xml.start(element);
        elements.forEach((name, property) -> {
            Object field = value.get(property);
            xml.elem(name, field == null ? null : String.valueOf(field));
        });
        xml.end(element);
    }

    private static void writeMap(XmlBuilder xml, Map<String, Object> map) {
        map.forEach((name, value) -> {
            if (value instanceof Map<?, ?> nested) {
                xml.start(name);
                writeMap(xml, cast(nested));
                xml.end(name);
            } else {
                xml.elem(name, String.valueOf(value));
            }
        });
    }

    private static void writeDefaultAnalytics(XmlBuilder xml, String element) {
        xml.start(element).elem("Version", "1.0");
        if ("Logging".equals(element)) {
            xml.elem("Delete", "false").elem("Read", "false").elem("Write", "false");
        } else {
            xml.elem("Enabled", "false");
        }
        xml.start("RetentionPolicy").elem("Enabled", "false").end("RetentionPolicy").end(element);
    }

    private static boolean bool(String text) throws InvalidBodyException {
        if ("true".equalsIgnoreCase(text) || "false".equalsIgnoreCase(text)) {
            return Boolean.parseBoolean(text);
        }
        throw new InvalidBodyException("Not a boolean: " + text, true);
    }

    private static int integer(String text) throws InvalidBodyException {
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException e) {
            throw new InvalidBodyException("Not an integer: " + text, true);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> cast(Object value) {
        return value instanceof Map<?, ?> map ? (Map<String, Object>) map : new LinkedHashMap<>();
    }

    private static Map<String, String> orderedPairs(String... pairs) {
        Map<String, String> map = new LinkedHashMap<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            map.put(pairs[i], pairs[i + 1]);
        }
        return map;
    }

    /** One element of the request body: its text when it is a leaf, else its child elements in order. */
    private record Node(String name, String text, List<Node> children) {

        Optional<Node> child(String childName) {
            return children.stream().filter(child -> childName.equals(child.name())).findFirst();
        }

        /** An analytics element as kept: its leaves as strings, {@code RetentionPolicy} as a nested map. */
        Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            for (Node child : children) {
                map.put(child.name(), child.children().isEmpty() ? child.text().strip() : child.toMap());
            }
            return map;
        }
    }

    private static List<Node> parse(String body) throws InvalidBodyException {
        if (body == null || body.isBlank()) {
            // No root element: every setting is kept, as for any root element left out.
            return List.of();
        }
        try {
            XMLStreamReader reader = XmlParser.newStreamReader(body.strip());
            try {
                while (reader.hasNext()) {
                    if (reader.next() == XMLStreamConstants.START_ELEMENT) {
                        if (!ROOT.equals(reader.getLocalName())) {
                            throw new InvalidBodyException("Root element must be " + ROOT, false);
                        }
                        return readElement(reader).children();
                    }
                }
                throw new InvalidBodyException("Missing " + ROOT, false);
            } finally {
                reader.close();
            }
        } catch (XMLStreamException e) {
            throw new InvalidBodyException(e.getMessage(), false);
        }
    }

    /** Reads the element the reader is on, up to its end tag. */
    private static Node readElement(XMLStreamReader reader) throws XMLStreamException {
        String name = reader.getLocalName();
        StringBuilder text = new StringBuilder();
        List<Node> children = new ArrayList<>();
        while (reader.hasNext()) {
            int event = reader.next();
            if (event == XMLStreamConstants.START_ELEMENT) {
                children.add(readElement(reader));
            } else if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA) {
                text.append(reader.getText());
            } else if (event == XMLStreamConstants.END_ELEMENT) {
                break;
            }
        }
        return new Node(name, text.toString(), children);
    }
}
