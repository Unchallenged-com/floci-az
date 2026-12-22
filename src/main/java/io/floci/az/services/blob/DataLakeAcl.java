package io.floci.az.services.blob;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * A path's POSIX ACL, as Learn's "Access control lists (ACLs) in Azure Data Lake Storage" evaluates it ("How the
 * system evaluates ACL permissions"): the owning user's entry when the caller owns the path, else a named user's entry
 * through the mask, else the first of the owning group's and the named groups' entries the caller is a member of that
 * grants the permissions through the mask, else other. "The mask applies only to the ACL entry of a named user, named
 * group, and the owning group", so other is read as it is. A missing mask lets every permission through. The owning
 * group is matched by membership: "a single user account isn't valid for providing permissions via the owning group".
 */
final class DataLakeAcl {

    /** The owner and owning group of a path created with Shared Key, an account SAS or a service SAS. */
    static final String SUPERUSER = "$superuser";
    static final int READ = 4;
    static final int WRITE = 2;
    static final int EXECUTE = 1;
    private static final String DEFAULT_SCOPE = "default:";

    /** One entry: {@code [default:]user|group|mask|other:[id]:rwx}. */
    record Entry(boolean defaultScope, String type, String id, int permissions) {
    }

    private final List<Entry> entries;

    private DataLakeAcl(List<Entry> entries) {
        this.entries = entries;
    }

    /** {@code acl} as the {@code x-ms-acl} header writes it; an entry that does not read as one is left out. */
    static DataLakeAcl parse(String acl) {
        List<Entry> entries = new ArrayList<>();
        if (acl == null) {
            return new DataLakeAcl(entries);
        }
        for (String raw : acl.split(",")) {
            String entry = raw.trim();
            boolean defaultScope = entry.startsWith(DEFAULT_SCOPE);
            String[] parts = (defaultScope ? entry.substring(DEFAULT_SCOPE.length()) : entry).split(":", -1);
            if (parts.length != 3 || parts[2].length() != 3) {
                continue;
            }
            entries.add(new Entry(defaultScope, parts[0].toLowerCase(Locale.ROOT), parts[1].toLowerCase(Locale.ROOT),
                    permissions(parts[2])));
        }
        return new DataLakeAcl(entries);
    }

    /**
     * {@code rwx} as bits; the sticky bit's {@code t} (with execute) and {@code T} (without) in the last place, as a
     * permissions string shows it.
     */
    static int permissions(String symbolic) {
        int bits = 0;
        bits |= symbolic.charAt(0) == 'r' ? READ : 0;
        bits |= symbolic.charAt(1) == 'w' ? WRITE : 0;
        char execute = symbolic.charAt(2);
        bits |= execute == 'x' || execute == 't' ? EXECUTE : 0;
        return bits;
    }

    /** Whether a directory's permissions string ({@code rwxrwxrwt}) carries the sticky bit. */
    static boolean sticky(String permissions) {
        return permissions != null && permissions.length() >= 9
                && (permissions.charAt(8) == 't' || permissions.charAt(8) == 'T');
    }

    boolean hasDefaults() {
        return entries.stream().anyMatch(Entry::defaultScope);
    }

    /**
     * Whether the access ACL grants {@code desired} to {@code caller}, a member of {@code groups}, on a path owned by
     * {@code owner} and the group {@code owningGroup}.
     */
    boolean grants(String owner, String owningGroup, String caller, Set<String> groups, int desired) {
        if (caller.equalsIgnoreCase(owner)) {
            return covers(access("user", ""), desired, EXECUTE | WRITE | READ);
        }
        int mask = mask();
        for (Entry entry : entries) {
            if (!entry.defaultScope() && "user".equals(entry.type()) && caller.equalsIgnoreCase(entry.id())) {
                return covers(entry.permissions(), desired, mask);
            }
        }
        for (Entry entry : entries) {
            if (entry.defaultScope() || !"group".equals(entry.type())) {
                continue;
            }
            String group = entry.id().isEmpty() ? owningGroup.toLowerCase(Locale.ROOT) : entry.id();
            if (!group.equals(caller.toLowerCase(Locale.ROOT)) && groups.contains(group)
                    && covers(entry.permissions(), desired, mask)) {
                return true;
            }
        }
        return covers(access("other", ""), desired, EXECUTE | WRITE | READ);
    }

    /**
     * The access ACL of a path created under a directory with this default ACL, or {@code null} when it has none.
     * "When a new file or sub-directory is created, it automatically copies the default ACL of its parent into its
     * own access ACL. A new sub-directory also copies it to its own default ACL" (the HDFS permissions guide Learn
     * points to, as Learn's "Default permissions on new files and directories" puts it). The requested permissions,
     * when given, filter the copied owning user's, mask's (or owning group's, without a mask) and other's entries, as
     * that guide's mode filtering does; the umask is ignored.
     *
     * @param requested the requested permissions as a symbolic string ({@code rwxr-x---}), or {@code null}
     */
    String inherited(boolean directory, String requested) {
        if (!hasDefaults()) {
            return null;
        }
        List<Entry> defaults = entries.stream().filter(Entry::defaultScope).toList();
        boolean masked = defaults.stream().anyMatch(entry -> "mask".equals(entry.type()));
        List<String> out = new ArrayList<>();
        for (Entry entry : defaults) {
            int permissions = entry.permissions();
            if (requested != null && requested.length() >= 9 && entry.id().isEmpty()) {
                permissions &= switch (entry.type()) {
                    case "user" -> permissions(requested.substring(0, 3));
                    case "mask" -> permissions(requested.substring(3, 6));
                    case "group" -> masked ? EXECUTE | WRITE | READ : permissions(requested.substring(3, 6));
                    default -> permissions(requested.substring(6, 9));
                };
            }
            out.add(format(entry.type(), entry.id(), permissions));
        }
        if (directory) {
            for (Entry entry : defaults) {
                out.add(DEFAULT_SCOPE + format(entry.type(), entry.id(), entry.permissions()));
            }
        }
        return String.join(",", out);
    }

    /**
     * The ACL {@code current} becomes under Set Access Control Recursive's {@code mode} (Learn's Path - Update,
     * {@code x-ms-acl}): {@code set} replaces the entries of each scope {@code requested} names, access or default;
     * {@code modify} replaces the entries of the same scope, type and id and adds the others; {@code remove} takes out
     * the entries it names ({@code [default:]type[:id]}, without permissions). A file has no default ACL, so default
     * entries leave it as it is.
     */
    static String changed(String current, String requested, String mode, boolean directory) {
        List<String> access = new ArrayList<>();
        List<String> defaults = new ArrayList<>();
        for (String entry : split(current)) {
            (entry.startsWith(DEFAULT_SCOPE) ? defaults : access).add(entry);
        }
        List<String> asked = new ArrayList<>();
        for (String entry : split(requested)) {
            if (directory || !entry.startsWith(DEFAULT_SCOPE)) {
                asked.add(entry);
            }
        }
        switch (mode) {
            case "set" -> {
                replaceScope(access, asked.stream().filter(entry -> !entry.startsWith(DEFAULT_SCOPE)).toList());
                replaceScope(defaults, asked.stream().filter(entry -> entry.startsWith(DEFAULT_SCOPE)).toList());
            }
            case "modify" -> {
                for (String entry : asked) {
                    List<String> scope = entry.startsWith(DEFAULT_SCOPE) ? defaults : access;
                    int index = indexOf(scope, key(entry));
                    if (index < 0) {
                        scope.add(entry);
                    } else {
                        scope.set(index, entry);
                    }
                }
            }
            default -> {
                Set<String> removed = new HashSet<>();
                for (String entry : asked) {
                    removed.add(key(entry));
                }
                access.removeIf(entry -> removed.contains(key(entry)));
                defaults.removeIf(entry -> removed.contains(key(entry)));
            }
        }
        List<String> out = new ArrayList<>(access);
        out.addAll(defaults);
        return String.join(",", out);
    }

    private static void replaceScope(List<String> scope, List<String> replacement) {
        if (!replacement.isEmpty()) {
            scope.clear();
            scope.addAll(replacement);
        }
    }

    private static int indexOf(List<String> scope, String key) {
        for (int index = 0; index < scope.size(); index++) {
            if (key(scope.get(index)).equals(key)) {
                return index;
            }
        }
        return -1;
    }

    /** What names an entry apart from its permissions: its scope, type and id ({@code default:user:alice}). */
    private static String key(String entry) {
        boolean defaultScope = entry.startsWith(DEFAULT_SCOPE);
        String[] parts = (defaultScope ? entry.substring(DEFAULT_SCOPE.length()) : entry).split(":", -1);
        String id = parts.length > 1 ? parts[1] : "";
        return ((defaultScope ? DEFAULT_SCOPE : "") + parts[0] + ":" + id).toLowerCase(Locale.ROOT);
    }

    private static List<String> split(String acl) {
        List<String> entries = new ArrayList<>();
        if (acl == null) {
            return entries;
        }
        for (String raw : acl.split(",")) {
            String entry = raw.trim();
            if (!entry.isEmpty()) {
                entries.add(entry);
            }
        }
        return entries;
    }

    private int access(String type, String id) {
        return entries.stream().filter(entry -> !entry.defaultScope() && type.equals(entry.type())
                        && id.equals(entry.id()))
                .mapToInt(Entry::permissions).findFirst().orElse(0);
    }

    private int mask() {
        return entries.stream().filter(entry -> !entry.defaultScope() && "mask".equals(entry.type()))
                .mapToInt(Entry::permissions).findFirst().orElse(EXECUTE | WRITE | READ);
    }

    private static boolean covers(int permissions, int desired, int mask) {
        return (permissions & mask & desired) == desired;
    }

    private static String format(String type, String id, int permissions) {
        return type + ":" + id + ":" + ((permissions & READ) != 0 ? "r" : "-")
                + ((permissions & WRITE) != 0 ? "w" : "-") + ((permissions & EXECUTE) != 0 ? "x" : "-");
    }
}
