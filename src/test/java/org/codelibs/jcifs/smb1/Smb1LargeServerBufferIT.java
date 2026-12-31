package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Properties;
import java.util.Random;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.it.AbstractSmbIT;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * SMB1 against a server that advertises a buffer of more than 64 KiB, with client buffers configured as large.
 *
 * <p>
 * Samba does not advertise one, so a relay rewrites MaxBufferSize in its NEGOTIATE reply. The shared server does
 * not normally accept SMB1, so this class starts its own server from the same image. It lives in this package to set the buffer
 * sizes of the legacy transport, which are otherwise read from system properties once for the whole JVM.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class Smb1LargeServerBufferIT extends AbstractSmbIT {

    private static final int CONFIGURED = 1048576;

    private static GenericContainer<?> samba;

    private static final Properties SAVED = new Properties();

    @BeforeAll
    static void startServer() throws IOException {
        // The legacy classes read these once for the whole JVM, so set what NtlmHttpSmb1IT needs, whichever of the two
        // runs first
        try (ByteArrayOutputStream settings = new ByteArrayOutputStream()) {
            Config.store(settings, "saved");
            SAVED.load(new ByteArrayInputStream(settings.toByteArray()));
        }
        Config.setProperty("jcifs.lmCompatibility", "0");
        Config.setProperty("jcifs.client.useExtendedSecurity", "false");
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the SMB1 server");
            Assumptions.abort("no Docker daemon is available to start the SMB1 server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        final String conf = replace(
                replace(replace(base, "server min protocol = SMB2_02", "server min protocol = NT1"), "server max protocol = SMB3_11",
                        "server max protocol = NT1\n   ntlm auth = ntlmv1-permitted"),
                "server signing = mandatory", "server signing = auto");
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        samba.start();
    }

    private static String replace(final String text, final String from, final String to) {
        assertTrue(text.contains(from), "smb.conf no longer contains: " + from);
        return text.replace(from, to);
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
        }
        Config.setProperties(SAVED);
    }

    @Test
    @DisplayName("the legacy stream reads more than 64 KiB at once")
    void legacyStreamReadsMoreThan64KiB() throws Exception {
        final byte[] data = data();
        try (TcpRelay relay = relay(131072)) {
            final SmbTransport transport = transport(relay);
            transport.rcv_buf_size = CONFIGURED;
            try {
                final SmbFile file = legacyFile(relay, "legacy-read.bin");
                try (SmbFileOutputStream out = new SmbFileOutputStream(file)) {
                    out.write(data);
                }
                final byte[] read = new byte[data.length];
                try (SmbFileInputStream in = new SmbFileInputStream(file)) {
                    assertEquals(read.length, in.read(read), "the first read");
                }
                assertArrayEquals(data, read);
            } finally {
                transport.disconnect(true);
            }
        }
    }

    @Test
    @DisplayName("the legacy stream writes more than 64 KiB at once")
    void legacyStreamWritesMoreThan64KiB() throws Exception {
        final byte[] data = data();
        // an advertised size whose low 16 bits are not zero, so that the logon goes through either way
        try (TcpRelay relay = relay(200000)) {
            final SmbTransport transport = transport(relay);
            transport.snd_buf_size = CONFIGURED;
            try {
                final SmbFile file = legacyFile(relay, "legacy-write.bin");
                try (SmbFileOutputStream out = new SmbFileOutputStream(file)) {
                    out.write(data);
                }
                assertEquals(data.length, file.length());
            } finally {
                transport.disconnect(true);
            }
        }
    }

    @Test
    @DisplayName("the legacy client logs on with a send buffer of more than 64 KiB")
    void legacyClientLogsOnWithALargeSendBuffer() throws Exception {
        try (TcpRelay relay = relay(131072)) {
            final SmbTransport transport = transport(relay);
            transport.snd_buf_size = CONFIGURED;
            try {
                assertTrue(legacyFile(relay, "").exists());
            } finally {
                transport.disconnect(true);
            }
        }
    }

    @Test
    @DisplayName("the client logs on with a send buffer of more than 64 KiB")
    void clientLogsOnWithALargeSendBuffer() throws Exception {
        final Properties props = smb1Properties();
        props.setProperty("jcifs.client.snd_buf_size", Integer.toString(CONFIGURED));
        final CIFSContext context = server().context(props);
        try (TcpRelay relay = relay(131072)) {
            assertTrue(new org.codelibs.jcifs.smb.impl.SmbFile(url(relay), context).exists());
        }
    }

    @Test
    @DisplayName("random access without large reads reads more than 64 KiB")
    void randomAccessWithoutLargeReadsReadsMoreThan64KiB() throws Exception {
        final String text = "0123456789".repeat(10000);
        final Properties props = smb1Properties();
        props.setProperty("jcifs.client.useLargeReadWrite", "false");
        props.setProperty("jcifs.client.rcv_buf_size", Integer.toString(CONFIGURED));
        final CIFSContext context = server().context(props);
        try (TcpRelay relay = relay(131072)) {
            final org.codelibs.jcifs.smb.impl.SmbFile file =
                    writeFile(new org.codelibs.jcifs.smb.impl.SmbFile(url(relay), context), "large-random.txt", text);
            try (org.codelibs.jcifs.smb.impl.SmbRandomAccessFile raf = file.openRandomAccess("r")) {
                final byte[] read = new byte[text.length()];
                raf.readFully(read);
                assertArrayEquals(text.getBytes(StandardCharsets.UTF_8), read);
            }
        }
    }

    // MaxBufferSize is unsigned, so from 2 GiB up it must not be taken for a negative limit

    @ParameterizedTest
    @ValueSource(ints = { 0x80000000, 0xFFFFFFFF })
    @DisplayName("the client transfers data intact when 2 GiB or more is advertised")
    void clientCopesWithAnAdvertisedSizeOf2GiBOrMore(final int advertised) throws Exception {
        final byte[] data = data();
        final Properties props = smb1Properties();
        // so that the write is sized by what the server advertised, as it is when packets are signed
        props.setProperty("jcifs.client.useLargeReadWrite", "false");
        final CIFSContext context = server().context(props);
        try (TcpRelay relay = relay(advertised);
                org.codelibs.jcifs.smb.impl.SmbFile file =
                        new org.codelibs.jcifs.smb.impl.SmbFile(url(relay) + "huge-buffer.bin", context)) {
            try (OutputStream out = file.getOutputStream()) {
                out.write(data);
            }
            try (InputStream in = file.getInputStream()) {
                assertArrayEquals(data, in.readAllBytes());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(ints = { 0x80000000, 0xFFFFFFFF })
    @DisplayName("the legacy client transfers data intact when 2 GiB or more is advertised")
    void legacyClientCopesWithAnAdvertisedSizeOf2GiBOrMore(final int advertised) throws Exception {
        final byte[] data = data();
        try (TcpRelay relay = relay(advertised)) {
            final SmbTransport transport = transport(relay);
            try {
                final SmbFile file = legacyFile(relay, "legacy-huge-buffer.bin");
                try (SmbFileOutputStream out = new SmbFileOutputStream(file)) {
                    out.write(data);
                }
                try (SmbFileInputStream in = new SmbFileInputStream(file)) {
                    assertArrayEquals(data, in.readAllBytes());
                }
            } finally {
                transport.disconnect(true);
            }
        }
    }

    private static byte[] data() {
        final byte[] data = new byte[0x10000];
        new Random(1).nextBytes(data);
        return data;
    }

    private static Properties smb1Properties() {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", "SMB1");
        props.setProperty("jcifs.client.maxVersion", "SMB1");
        props.setProperty("jcifs.client.responseTimeout", "10000");
        return props;
    }

    private static String url(final TcpRelay relay) {
        return "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
    }

    /** The transport the legacy classes will take for the relay's address. */
    private static SmbTransport transport(final TcpRelay relay) throws IOException {
        return SmbTransport.getSmbTransport(UniAddress.getByName(relay.host()), relay.port());
    }

    private static SmbFile legacyFile(final TcpRelay relay, final String name) throws IOException {
        return new SmbFile(url(relay) + name, new NtlmPasswordAuthentication("", server().user(), server().password()));
    }

    /** A relay in front of the server that makes it advertise the given MaxBufferSize. */
    private static TcpRelay relay(final int advertised) throws IOException {
        final TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445));
        relay.inspectMessages((fromServer, message) -> {
            // NEGOTIATE reply: 32 bytes of header, then WordCount, DialectIndex, SecurityMode, MaxMpxCount and
            // MaxNumberVcs ahead of MaxBufferSize
            if (fromServer && message[4] == 0x72 && message[32] == 17) {
                for (int i = 0; i < 4; i++) {
                    message[40 + i] = (byte) (advertised >>> 8 * i);
                }
            }
        });
        return relay;
    }
}
