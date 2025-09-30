import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Console;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Scanner;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class SecurePasswordManager {

    // ----- File format constants -----
    private static final int MAGIC = 0x53504D31; // "SPM1"
    private static final int VERSION = 1;
    private static final int SALT_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int DEFAULT_ITERATIONS = 150_000; // adjust for your machine

    // ----- Model -----
    public static class Credential implements Serializable {
        private static final long serialVersionUID = 1L;
        public String site;
        public String username;
        public String password;    

        public Credential(String site, String username, String password) {
            this.site = site;
            this.username = username;
            this.password = password;
        }

        @Override
        public String toString() {
            return "Site: " + site + " | Username: " + username;
        }
    }

    // ----- Vault holds metadata + credentials list -----
    public static class VaultData implements Serializable {
        private static final long serialVersionUID = 1L;
        public List<Credential> credentials = new ArrayList<>();
        public Date lastModified = new Date();
        public int version = VERSION;
    }

    // ----- Crypto helpers -----
    private static SecretKey deriveKey(char[] masterPassword, byte[] salt, int iterations)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        KeySpec spec = new PBEKeySpec(masterPassword, salt, iterations, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }

    private static byte[] encrypt(SecretKey key, byte[] iv, byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_BITS, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        return cipher.doFinal(plaintext);
    }

    private static byte[] decrypt(SecretKey key, byte[] iv, byte[] ciphertext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_BITS, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, spec);
        return cipher.doFinal(ciphertext);
    }

    // ----- Serialization helpers -----
    private static byte[] serialize(Object obj) throws IOException {
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream();
             ObjectOutputStream oos = new ObjectOutputStream(bos)) {
            oos.writeObject(obj);
            return bos.toByteArray();
        }
    }

    private static <T> T deserialize(byte[] data, Class<T> type)
            throws IOException, ClassNotFoundException {
        try (ByteArrayInputStream bis = new ByteArrayInputStream(data);
             ObjectInputStream ois = new ObjectInputStream(bis)) {
            Object o = ois.readObject();
            return type.cast(o);
        }
    }

    // ----- Vault IO (file streams + data streams) -----
    public static class VaultIO {
        private final File file;

        public VaultIO(File file) {
            this.file = file;
        }

        public boolean exists() {
            return file.exists();
        }

        public void save(VaultData data, char[] masterPassword, int iterations)
                throws Exception {
            SecureRandom rnd = SecureRandom.getInstanceStrong();
            byte[] salt = new byte[SALT_LEN];
            byte[] iv = new byte[IV_LEN];
            rnd.nextBytes(salt);
            rnd.nextBytes(iv);

            SecretKey key = deriveKey(masterPassword, salt, iterations);
            byte[] plain = serialize(data);
            byte[] cipher = encrypt(key, iv, plain);

            try (FileOutputStream fos = new FileOutputStream(file);
                 DataOutputStream dos = new DataOutputStream(fos)) {
                dos.writeInt(MAGIC);
                dos.writeInt(VERSION);
                dos.writeInt(iterations);
                dos.write(salt);
                dos.write(iv);
                dos.writeInt(cipher.length);
                dos.write(cipher);
                dos.flush();
            }
        }

        public VaultData load(char[] masterPassword) throws Exception {
            try (FileInputStream fis = new FileInputStream(file);
                 DataInputStream dis = new DataInputStream(fis)) {
                int magic = dis.readInt();
                if (magic != MAGIC) throw new IOException("Invalid vault file (magic).");
                int version = dis.readInt();
                if (version != VERSION) throw new IOException("Unsupported vault version: " + version);
                int iterations = dis.readInt();
                byte[] salt = new byte[SALT_LEN];
                dis.readFully(salt);
                byte[] iv = new byte[IV_LEN];
                dis.readFully(iv);
                int clen = dis.readInt();
                if (clen < 1 || clen > 100_000_000) throw new IOException("Invalid ciphertext length.");
                byte[] cipher = new byte[clen];
                dis.readFully(cipher);

                SecretKey key = deriveKey(masterPassword, salt, iterations);
                byte[] plain = decrypt(key, iv, cipher);
                return deserialize(plain, VaultData.class);
            } catch (AEADBadTagException badTag) {
                throw new SecurityException("Wrong master password or file corrupted.");
            }
        }

        public void reencrypt(VaultData data, char[] oldMaster, char[] newMaster, int newIterations)
                throws Exception {
            // Just save with a new salt/iv and derived key from newMaster
            save(data, newMaster, newIterations);
        }
    }

    // ----- Console UI -----
    private static final Scanner SC = new Scanner(System.in);

    private static String prompt(String label) {
        System.out.print(label);
        return SC.nextLine().trim();
    }

    private static char[] promptPassword(String label) {
        Console console = System.console();
        if (console != null) {
            char[] p = console.readPassword(label);
            return (p == null ? new char[0] : p);
        }
        // Fallback when running in IDEs where System.console() is null
        System.out.print(label);
        return SC.nextLine().toCharArray();
    }

    private static void pressEnter() {
        System.out.print("\nPress ENTER to continue...");
        SC.nextLine();
    }

    private static void listCredentials(VaultData data) {
        if (data.credentials.isEmpty()) {
            System.out.println("No credentials stored.");
            return;
        }
        System.out.println("\n# | Site                          | Username");
        System.out.println("---+-------------------------------+-------------------------");
        int i = 1;
        for (Credential c : data.credentials) {
            System.out.printf("%2d | %-29s | %-23s%n", i++, c.site, c.username);
        }
    }

    private static int pickIndex(VaultData data) {
        listCredentials(data);
        if (data.credentials.isEmpty()) return -1;
        String s = prompt("\nEnter item # (or 0 to cancel): ");
        try {
            int idx = Integer.parseInt(s);
            if (idx == 0) return -1;
            if (idx < 1 || idx > data.credentials.size()) {
                System.out.println("Invalid index.");
                return -1;
            }
            return idx - 1;
        } catch (NumberFormatException e) {
            System.out.println("Invalid number.");
            return -1;
        }
    }

    private static void addCredential(VaultData data) {
        String site = prompt("Site/App: ");
        String user = prompt("Username: ");
        String pass = prompt("Password: ");
        data.credentials.add(new Credential(site, user, pass));
        data.lastModified = new Date();
        System.out.println("Added.");
    }

    private static void viewCredential(VaultData data) {
        int idx = pickIndex(data);
        if (idx < 0) return;
        Credential c = data.credentials.get(idx);
        System.out.println("\n--- CREDENTIAL ---");
        System.out.println("Site     : " + c.site);
        System.out.println("Username : " + c.username);
        System.out.println("Password : " + c.password);
    }

    private static void updateCredential(VaultData data) {
        int idx = pickIndex(data);
        if (idx < 0) return;
        Credential c = data.credentials.get(idx);
        String site = prompt("Site/App [" + c.site + "]: ");
        String user = prompt("Username [" + c.username + "]: ");
        String pass = prompt("Password [hidden to skip]: ");

        if (!site.isEmpty()) c.site = site;
        if (!user.isEmpty()) c.username = user;
        if (!pass.isEmpty()) c.password = pass;

        data.lastModified = new Date();
        System.out.println("Updated.");
    }

    private static void deleteCredential(VaultData data) {
        int idx = pickIndex(data);
        if (idx < 0) return;
        Credential removed = data.credentials.remove(idx);
        data.lastModified = new Date();
        System.out.println("Deleted: " + removed.site + " (" + removed.username + ")");
    }

    private static void changeMasterPassword(VaultIO io, VaultData data) {
        try {
            char[] current = promptPassword("Enter current master password: ");
            // Validate current by attempting a load
            try {
                // temp save to a byte array with current to ensure correctness? Not needed.
                // We just try to open the file using current and discard result.
                io.load(current); // if fails, throws
            } catch (Exception e) {
                System.out.println("Current master password incorrect.");
                Arrays.fill(current, '\0');
                return;
            }

            char[] newPass1 = promptPassword("New master password: ");
            char[] newPass2 = promptPassword("Confirm new master password: ");
            if (!Arrays.equals(newPass1, newPass2)) {
                System.out.println("Passwords do not match.");
                Arrays.fill(newPass1, '\0');
                Arrays.fill(newPass2, '\0');
                Arrays.fill(current, '\0');
                return;
            }
            io.reencrypt(data, current, newPass1, DEFAULT_ITERATIONS);
            System.out.println("Master password changed and vault re-encrypted.");
            Arrays.fill(newPass1, '\0');
            Arrays.fill(newPass2, '\0');
            Arrays.fill(current, '\0');
        } catch (Exception e) {
            System.out.println("Error changing master password: " + e.getMessage());
        }
    }

    private static void menuLoop(VaultIO io, VaultData data, char[] masterPassword) {
        while (true) {
            System.out.println("\n=== Secure Password Manager ===");
            System.out.println("Stored: " + data.credentials.size() + " | Last Modified: " + data.lastModified);
            System.out.println("1) Add credential");
            System.out.println("2) List credentials");
            System.out.println("3) View a credential");
            System.out.println("4) Update a credential");
            System.out.println("5) Delete a credential");
            System.out.println("6) Change master password");
            System.out.println("7) Save");
            System.out.println("8) Save & Exit");
            System.out.print("Choose: ");

            String choice = SC.nextLine().trim();
            switch (choice) {
                case "1":
                    addCredential(data);
                    break;
                case "2":
                    listCredentials(data);
                    pressEnter();
                    break;
                case "3":
                    viewCredential(data);
                    pressEnter();
                    break;
                case "4":
                    updateCredential(data);
                    break;
                case "5":
                    deleteCredential(data);
                    break;
                case "6":
                    changeMasterPassword(io, data);
                    break;
                case "7":
                    try {
                        io.save(data, masterPassword, DEFAULT_ITERATIONS);
                        System.out.println("Saved.");
                    } catch (Exception e) {
                        System.out.println("Save error: " + e.getMessage());
                    }
                    break;
                case "8":
                    try {
                        io.save(data, masterPassword, DEFAULT_ITERATIONS);
                        System.out.println("Saved. Bye!");
                    } catch (Exception e) {
                        System.out.println("Save error: " + e.getMessage());
                    }
                    return;
                default:
                    System.out.println("Invalid choice.");
            }
        }
    }

    // ----- Main flow -----
    public static void main(String[] args) {
        System.out.println("Secure Password Manager (AES-GCM + PBKDF2) — File Streams");
        if (args.length != 1) {
            System.out.println("Usage: java SecurePasswordManager <vault-file>");
            return;
        }
        File vaultFile = new File(args[0]);
        VaultIO io = new VaultIO(vaultFile);

        try {
            VaultData data;
            char[] master;

            if (!io.exists()) {
                System.out.println("No vault found. Creating a new one at: " + vaultFile.getAbsolutePath());
                while (true) {
                    char[] p1 = promptPassword("Create master password: ");
                    char[] p2 = promptPassword("Confirm master password: ");
                    if (p1.length == 0) {
                        System.out.println("Master password cannot be empty.");
                        continue;
                    }
                    if (!Arrays.equals(p1, p2)) {
                        System.out.println("Passwords do not match. Try again.");
                        continue;
                    }
                    master = Arrays.copyOf(p1, p1.length);
                    Arrays.fill(p1, '\0');
                    Arrays.fill(p2, '\0');
                    break;
                }
                data = new VaultData();
                io.save(data, master, DEFAULT_ITERATIONS);
                System.out.println("Vault created.");
            } else {
                System.out.println("Vault found: " + vaultFile.getAbsolutePath());
                int attempts = 3;
                while (true) {
                    char[] mp = promptPassword("Enter master password: ");
                    try {
                        data = io.load(mp);
                        master = Arrays.copyOf(mp, mp.length);
                        Arrays.fill(mp, '\0');
                        System.out.println("Unlocked.");
                        break;
                    } catch (SecurityException se) {
                        Arrays.fill(mp, '\0');
                        attempts--;
                        System.out.println(se.getMessage() + " Attempts left: " + attempts);
                        if (attempts <= 0) return;
                    }
                }
            }

            menuLoop(io, data, master);
            Arrays.fill(master, '\0');
        } catch (Exception e) {
            System.err.println("Fatal error: " + e.getMessage());
        }
    }
}
