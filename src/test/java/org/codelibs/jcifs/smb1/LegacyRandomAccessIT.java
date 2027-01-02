/*
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInput;
import java.io.DataInputStream;
import java.io.DataOutput;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;

import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The typed reads and writes of the legacy {@link SmbRandomAccessFile}, which are expected to behave as those of
 * {@link java.io.RandomAccessFile} do.
 */
@RequiresBackend(SmbBackend.SAMBA)
class LegacyRandomAccessIT extends LegacySambaIT {

    /** A string that takes one, two and three bytes per character, and the two-byte form of NUL, at its end too. */
    private static final String MIXED = "a\u0000\u007f\u0080\u00e9\u07ff\u0800\u20ac\ud83d\ude00\u0000";

    /** 65535 bytes of modified UTF-8, the most writeUTF can write, and more than one reply carries. */
    private static final String LONGEST = "\u00e9".repeat(32767) + "z";

    /** An offset that does not fit in 32 bits. */
    private static final long LARGE_OFFSET = (1L << 32) + 12345;

    @ParameterizedTest
    @ValueSource(strings = { DEFAULTS, SIGNED, NO_EXTENDED_SECURITY })
    @DisplayName("every typed value is written as DataOutput defines it and read back")
    void typedValuesRoundTrip(final String profile) throws Exception {
        final String directory = newDirectory();
        final ByteArrayOutputStream reference = new ByteArrayOutputStream();
        writeValues(new DataOutputStream(reference));

        runClient(Client.class, profile, List.of(), "roundTrip", directory);

        assertEquals(sha256(reference.toByteArray()), serverSha256(directory + "/values.bin"));
    }

    @ParameterizedTest
    @ValueSource(strings = { DEFAULTS, SIGNED, NO_EXTENDED_SECURITY })
    @DisplayName("length() follows what is written and set through the same file")
    void lengthFollowsWritesAndResizing(final String profile) throws Exception {
        runClient(Client.class, profile, List.of(), "lengths", newDirectory());
    }

    @Test
    @DisplayName("a length beyond 4 GiB is set as it is given")
    void setsALengthBeyondFourGibibytes() throws Exception {
        final String directory = newDirectory();

        runClient(Client.class, DEFAULTS, List.of(), "largeLength", directory);

        assertEquals(String.valueOf((1L << 32) + 100), shell("stat -c %s /srv/share/" + directory + "/large-length.bin").trim());
    }

    @ParameterizedTest
    @ValueSource(strings = { DEFAULTS, SIGNED, NO_EXTENDED_SECURITY })
    @DisplayName("appending streams go on where the file ends")
    void appendingStreamsGoOnAtTheEnd(final String profile) throws Exception {
        final String directory = newDirectory();

        runClient(Client.class, profile, List.of(), "appends", directory);

        assertEquals("first,second,third,before,after,", shell("cat /srv/share/" + directory + "/appended.txt"));
    }

    @Test
    @DisplayName("an appending stream that cannot learn the length writes nothing")
    void appendingStreamNeedsTheLength() throws Exception {
        final String directory = newDirectory();

        runClient(Client.class, DEFAULTS, List.of(), "appendWithoutLength", directory);

        assertEquals("0123456789", shell("cat /srv/share/" + directory + "/kept.txt"));
    }

    @Test
    @DisplayName("a stream writes each part once, in its place, without NT SMBs")
    void streamWritesWithoutNtSmbs() throws Exception {
        final String directory = newDirectory();

        runClient(Client.class, DEFAULTS, List.of("-Djcifs.client.useNTSmbs=false"), "plainWrites", directory);

        assertEquals(sha256(content()), serverSha256(directory + "/plain.bin"));
    }

    @Test
    @DisplayName("without NT SMBs, a stream does not write where its position does not fit in 32 bits")
    void streamRefusesAPositionBeyond32BitsWithoutNtSmbs() throws Exception {
        final String directory = newDirectory();

        runClient(Client.class, DEFAULTS, List.of("-Djcifs.client.useNTSmbs=false"), "plainBeyond", directory);

        assertEquals("0123456789", shell("cat /srv/share/" + directory + "/kept.txt"));
    }

    @Test
    @DisplayName("length() follows a file that a stream, a copy or a rename replaces")
    void lengthFollowsAReplacedFile() throws Exception {
        runClient(Client.class, DEFAULTS, List.of(), "replaced", newDirectory());
    }

    @Test
    @DisplayName("a typed read fails when the file ends inside the value")
    void typedReadFailsWhenTheFileEndsInside() throws Exception {
        runClient(Client.class, DEFAULTS, List.of(), "endInside", newDirectory());
    }

    @Test
    @DisplayName("lines are split as java.io.RandomAccessFile splits them")
    void linesAreReadAsRandomAccessFileReadsThem() throws Exception {
        runClient(Client.class, DEFAULTS, List.of(), "lines", newDirectory());
    }

    @Test
    @DisplayName("the longest UTF string round trips and a longer one is refused")
    void longestUtfStringRoundTrips() throws Exception {
        final String directory = newDirectory();
        final ByteArrayOutputStream reference = new ByteArrayOutputStream();
        new DataOutputStream(reference).writeUTF(LONGEST);

        runClient(Client.class, DEFAULTS, List.of(), "longUtf", directory);

        assertEquals(sha256(reference.toByteArray()), serverSha256(directory + "/long.bin"));
    }

    @ParameterizedTest
    @ValueSource(strings = { DEFAULTS, SIGNED })
    @DisplayName("configured buffers of 1 MiB read and write data intact")
    void largeConfiguredBuffersKeepDataIntact(final String profile) throws Exception {
        final String directory = newDirectory();

        runClient(Client.class, profile, List.of("-Djcifs.client.rcv_buf_size=1048576", "-Djcifs.client.snd_buf_size=1048576"),
                "largeBuffers", directory);

        assertEquals(sha256(content()), serverSha256(directory + "/large.bin"));
    }

    @Test
    @DisplayName("data beyond 4 GiB is written and read back")
    void offsetsBeyondFourGibibytes() throws Exception {
        final String directory = newDirectory();

        runClient(Client.class, DEFAULTS, List.of(), "largeOffsets", directory);

        assertEquals(String.valueOf(LARGE_OFFSET + 5), shell("stat -c %s /srv/share/" + directory + "/large.bin").trim());
    }

    private static void writeValues(final DataOutput out) throws IOException {
        out.writeBoolean(true);
        out.writeBoolean(false);
        out.writeByte(-2);
        out.write(200);
        out.writeShort(Short.MIN_VALUE + 1);
        out.writeShort(0xFEDC);
        out.writeChar('\u20ac');
        out.writeInt(0x80A1B2C3);
        out.writeLong(0x8091A2B3C4D5E6F7L);
        out.writeFloat(-1234.5f);
        out.writeDouble(Math.PI);
        out.writeUTF("");
        out.writeUTF(MIXED);
        out.writeBytes("bytes");
        out.writeChars("ch\u00e9");
        out.writeInt(-1);
    }

    private static void assertValues(final DataInput in) throws IOException {
        assertEquals(true, in.readBoolean());
        assertEquals(false, in.readBoolean());
        assertEquals((byte) -2, in.readByte());
        assertEquals(200, in.readUnsignedByte());
        assertEquals((short) (Short.MIN_VALUE + 1), in.readShort());
        assertEquals(0xFEDC, in.readUnsignedShort());
        assertEquals('\u20ac', in.readChar());
        assertEquals(0x80A1B2C3, in.readInt());
        assertEquals(0x8091A2B3C4D5E6F7L, in.readLong());
        assertEquals(-1234.5f, in.readFloat());
        assertEquals(Math.PI, in.readDouble());
        assertEquals("", in.readUTF());
        assertEquals(MIXED, in.readUTF());
        final byte[] bytes = new byte[5];
        in.readFully(bytes);
        assertEquals("bytes", new String(bytes, StandardCharsets.US_ASCII));
        assertEquals('c', in.readChar());
        assertEquals('h', in.readChar());
        assertEquals('\u00e9', in.readChar());
        assertEquals(-1, in.readInt());
    }

    private static byte[] content() {
        final byte[] content = new byte[300_000];
        new Random(42).nextBytes(content);
        return content;
    }

    private static String sha256(final byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private static String serverSha256(final String path) throws Exception {
        return shell("sha256sum /srv/share/" + path).substring(0, 64);
    }

    /** The legacy client. */
    public static final class Client {

        /**
         * @param args server, share, user, password, scenario and directory
         */
        public static void main(final String[] args) {
            try {
                run("smb1://" + args[0] + "/" + args[1] + "/" + args[5] + "/", new NtlmPasswordAuthentication("", args[2], args[3]),
                        args[4]);
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        private static void run(final String directory, final NtlmPasswordAuthentication auth, final String scenario) throws Exception {
            switch (scenario) {
            case "roundTrip" -> {
                final SmbFile file = new SmbFile(directory + "values.bin", auth);
                try (Closing out = new Closing(new SmbRandomAccessFile(file, "rw"))) {
                    writeValues(out.file);
                }
                try (Closing in = new Closing(new SmbRandomAccessFile(file, "r"))) {
                    assertValues(in.file);
                    assertEquals(in.file.length(), in.file.getFilePointer());
                    assertEquals(-1, in.file.read());
                    // and again from a position reached by seeking and skipping
                    in.file.seek(0);
                    assertEquals(2, in.file.skipBytes(2));
                    assertEquals((byte) -2, in.file.readByte());
                }
            }
            case "lengths" -> {
                try (Closing raf = new Closing(new SmbRandomAccessFile(new SmbFile(directory + "grow.bin", auth), "rw"))) {
                    assertEquals(0, raf.file.length());
                    raf.file.write("0123456789".getBytes(StandardCharsets.US_ASCII));
                    assertEquals(10, raf.file.length());
                    raf.file.seek(20);
                    raf.file.write(1);
                    assertEquals(21, raf.file.length());
                    raf.file.setLength(4);
                    assertEquals(4, raf.file.length());
                    raf.file.setLength(30);
                    assertEquals(30, raf.file.length());
                }
            }
            case "largeLength" -> {
                try (Closing raf = new Closing(new SmbRandomAccessFile(new SmbFile(directory + "large-length.bin", auth), "rw"))) {
                    raf.file.write("0123456789".getBytes(StandardCharsets.US_ASCII));
                    raf.file.setLength((1L << 32) + 100);
                }
            }
            case "appends" -> {
                final SmbFile file = new SmbFile(directory + "appended.txt", auth);
                for (final String part : List.of("first,", "second,", "third,")) {
                    try (SmbFileOutputStream out = new SmbFileOutputStream(file, true)) {
                        out.write(part.getBytes(StandardCharsets.US_ASCII));
                    }
                }
                try (SmbFileOutputStream out = new SmbFileOutputStream(file, true)) {
                    out.write("before,".getBytes(StandardCharsets.US_ASCII));
                    // the stream has to open the file again, as after a lost connection
                    file.close();
                    out.write("after,".getBytes(StandardCharsets.US_ASCII));
                }
            }
            case "replaced" -> {
                final SmbFile source = write(new SmbFile(directory + "source.txt", auth), "0123456789");
                final SmbFile rewritten = write(new SmbFile(directory + "rewritten.txt", auth), "0123456789");
                assertEquals(10, rewritten.length());
                write(rewritten, "abc");
                assertEquals(3, rewritten.length());

                source.copyTo(rewritten);
                assertEquals(10, rewritten.length());

                final SmbFile renamed = write(new SmbFile(directory + "renamed.txt", auth), "abc");
                assertEquals(3, renamed.length());
                // a second object for the same name removes the file, so that this one still has its length
                new SmbFile(directory + "renamed.txt", auth).delete();
                source.renameTo(renamed);
                assertEquals(10, renamed.length());
            }
            case "appendWithoutLength" -> {
                write(new SmbFile(directory + "kept.txt", auth), "0123456789");
                // the query for the length fails, as one that gets no reply does
                final SmbFile file = new SmbFile(directory + "kept.txt", auth) {
                    @Override
                    public long length() throws SmbException {
                        throw new SmbException("no reply");
                    }
                };
                assertThrows(SmbException.class, () -> {
                    try (SmbFileOutputStream out = new SmbFileOutputStream(file, true)) {
                        out.write('x');
                    }
                });
            }
            case "plainWrites" -> {
                final byte[] content = content();
                try (SmbFileOutputStream out = new SmbFileOutputStream(new SmbFile(directory + "plain.bin", auth))) {
                    out.write(content, 0, 100_000);
                    out.write(content, 100_000, content.length - 100_000);
                }
            }
            case "plainBeyond" -> {
                write(new SmbFile(directory + "kept.txt", auth), "0123456789");
                // a file of 4 GiB and two bytes, without putting one on the server
                final SmbFile file = new SmbFile(directory + "kept.txt", auth) {
                    @Override
                    public long length() {
                        return (1L << 32) + 2;
                    }
                };
                try (SmbFileOutputStream out = new SmbFileOutputStream(file, true)) {
                    assertThrows(SmbException.class, () -> out.write('x'));
                }
            }
            case "endInside" -> endInside(new SmbFile(directory + "short.bin", auth));
            case "lines" -> lines(new SmbFile(directory + "lines.txt", auth));
            case "longUtf" -> {
                final SmbFile file = new SmbFile(directory + "long.bin", auth);
                try (Closing raf = new Closing(new SmbRandomAccessFile(file, "rw"))) {
                    raf.file.writeUTF(LONGEST);
                    final long end = raf.file.getFilePointer();
                    assertThrows(SmbException.class, () -> raf.file.writeUTF(LONGEST + "z"));
                    assertEquals(end, raf.file.getFilePointer(), "nothing is written of a string that is refused");
                    raf.file.seek(0);
                    assertEquals(LONGEST, raf.file.readUTF());
                    assertEquals(end, raf.file.getFilePointer());
                }
            }
            case "largeBuffers" -> {
                final byte[] content = content();
                final SmbFile file = new SmbFile(directory + "large.bin", auth);
                try (Closing raf = new Closing(new SmbRandomAccessFile(file, "rw"))) {
                    raf.file.write(content);
                    assertEquals(content.length, raf.file.getFilePointer());
                    final byte[] read = new byte[content.length];
                    raf.file.seek(0);
                    raf.file.readFully(read);
                    assertArrayEquals(content, read);
                    assertEquals(content.length, raf.file.getFilePointer());
                    raf.file.seek(123_457);
                    assertEquals(new DataInputStream(new ByteArrayInputStream(content, 123_457, 8)).readLong(), raf.file.readLong());
                    assertEquals(123_465, raf.file.getFilePointer());
                }
            }
            case "largeOffsets" -> {
                final byte[] data = "large".getBytes(StandardCharsets.US_ASCII);
                final byte[] read = new byte[data.length];
                try (Closing raf = new Closing(new SmbRandomAccessFile(new SmbFile(directory + "large.bin", auth), "rw"))) {
                    raf.file.seek(LARGE_OFFSET);
                    raf.file.write(data);
                    assertEquals(LARGE_OFFSET + data.length, raf.file.length());
                    raf.file.seek(LARGE_OFFSET);
                    raf.file.readFully(read);
                    assertArrayEquals(data, read);
                    // an offset cut to 32 bits would have written here
                    raf.file.seek(LARGE_OFFSET - (1L << 32));
                    raf.file.readFully(read);
                    assertArrayEquals(new byte[data.length], read);
                }
            }
            default -> throw new IllegalArgumentException(scenario);
            }
        }

        private static SmbFile write(final SmbFile file, final String contents) throws IOException {
            try (SmbFileOutputStream out = new SmbFileOutputStream(file)) {
                out.write(contents.getBytes(StandardCharsets.US_ASCII));
            }
            return file;
        }

        private static void endInside(final SmbFile file) throws Exception {
            final long length = 16;
            try (Closing raf = new Closing(new SmbRandomAccessFile(file, "rw"))) {
                raf.file.write("0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
            }
            final List<String> failures = new ArrayList<>();
            try (Closing raf = new Closing(new SmbRandomAccessFile(file, "r"))) {
                final SmbRandomAccessFile in = raf.file;
                final List<TypedRead> reads = List.of(new TypedRead("readBoolean", 1, in::readBoolean),
                        new TypedRead("readByte", 1, in::readByte), new TypedRead("readUnsignedByte", 1, in::readUnsignedByte),
                        new TypedRead("readShort", 2, in::readShort), new TypedRead("readUnsignedShort", 2, in::readUnsignedShort),
                        new TypedRead("readChar", 2, in::readChar), new TypedRead("readInt", 4, in::readInt),
                        new TypedRead("readLong", 8, in::readLong), new TypedRead("readFloat", 4, in::readFloat),
                        new TypedRead("readDouble", 8, in::readDouble), new TypedRead("readFully", 6, () -> {
                            in.readFully(new byte[6]);
                            return null;
                        }));
                for (final TypedRead read : reads) {
                    // every number of bytes short of the whole value, down to none
                    for (int there = 0; there < read.width(); there++) {
                        in.seek(length - there);
                        try {
                            final Object value = read.read().call();
                            failures.add(read.name() + " with " + there + " bytes returned " + value);
                        } catch (final SmbException expected) {
                            // the file ends inside the value
                        }
                    }
                }
                // a whole value that ends with the file
                in.seek(length - 8);
                assertEquals(0x3839616263646566L, in.readLong());
                assertEquals(-1, in.read(new byte[4]));
                assertNull(in.readLine());
                in.seek(length - 3);
                final byte[] rest = new byte[8];
                assertEquals(3, in.read(rest));
                assertEquals("def", new String(rest, 0, 3, StandardCharsets.US_ASCII));
                // the string announces 0x3031 bytes, of which 14 are there
                in.seek(0);
                assertThrows(SmbException.class, in::readUTF);
            }
            assertTrue(failures.isEmpty(), String.join("\n", failures));
        }

        private static void lines(final SmbFile file) throws Exception {
            final byte[] content = "one\ntwo\r\nthree\r\rfive\n\nsix\u00e9\u00ff\r\n\r\nlast\r".getBytes(StandardCharsets.ISO_8859_1);
            final byte[] noTerminator = "tail".getBytes(StandardCharsets.ISO_8859_1);
            final Path local = Files.createTempFile("lines", ".txt");
            try {
                for (final byte[] text : List.of(content, noTerminator, new byte[0])) {
                    Files.write(local, text);
                    try (Closing raf = new Closing(new SmbRandomAccessFile(file, "rw"))) {
                        raf.file.setLength(0);
                        raf.file.write(text);
                    }
                    try (RandomAccessFile expected = new RandomAccessFile(local.toFile(), "r");
                            Closing raf = new Closing(new SmbRandomAccessFile(file, "r"))) {
                        String line;
                        do {
                            line = expected.readLine();
                            assertEquals(line, raf.file.readLine());
                            assertEquals(expected.getFilePointer(), raf.file.getFilePointer(), "after " + line);
                        } while (line != null);
                    }
                }
            } finally {
                Files.delete(local);
            }
        }

        private record TypedRead(String name, int width, java.util.concurrent.Callable<Object> read) {
        }

        /** The legacy class is not AutoCloseable. */
        private record Closing(SmbRandomAccessFile file) implements AutoCloseable {
            @Override
            public void close() throws SmbException {
                this.file.close();
            }
        }
    }
}
