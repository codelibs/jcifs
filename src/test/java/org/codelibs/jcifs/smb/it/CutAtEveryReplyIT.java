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
package org.codelibs.jcifs.smb.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;

import org.codelibs.jcifs.smb.ACE;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The connection is lost at each reply in turn of one piece of work: connecting, signing in, listing, reading and
 * looking up an ACL.
 *
 * <p>
 * Wherever it happens, the work either fails or gives the right answer - never a shorter listing or a shorter file -
 * and the next attempt on the same context gives the right answer.
 * </p>
 */
class CutAtEveryReplyIT extends AbstractSmbIT {

    private static final int BYTES = 200_000;

    private SmbFile workDir;

    @AfterEach
    void removeWorkDir() {
        deleteQuietly(this.workDir);
    }

    @Test
    @Timeout(120)
    @DisplayName("losing the connection at any reply fails the work or leaves it complete")
    void losingTheConnectionAtAnyReply() throws Exception {
        this.workDir = createWorkDir(server().context(), server().share());
        final byte[] content = new byte[BYTES];
        new Random(5).nextBytes(content);
        final SmbFile file = new SmbFile(this.workDir, "data.bin");
        try (OutputStream out = file.getOutputStream()) {
            out.write(content);
        }
        for (int i = 0; i < 20; i++) {
            writeFile(this.workDir, "other-" + i + ".txt", "x");
        }

        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", "5000");
        final AtomicInteger replies = new AtomicInteger();
        final AtomicInteger cutAt = new AtomicInteger();
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.inspectMessages((fromServer, message) -> {
                if (fromServer && replies.incrementAndGet() == cutAt.get()) {
                    relay.dropConnections();
                }
            });
            final String base = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/" + this.workDir.getName();

            final CIFSContext reference = server().context(props);
            final List<String> expected = work(base, content, reference);
            reference.close();
            assertTrue(expected.contains("content true"), expected::toString);
            assertEquals(21, expected.stream().filter(name -> name.endsWith(".txt") || name.equals("data.bin")).count());
            final int total = replies.get();
            assertTrue(total > 8, "only " + total + " replies were seen");

            int failures = 0;
            for (int cut = 1; cut <= total; cut++) {
                relay.dropConnections();
                replies.set(0);
                cutAt.set(cut);
                final CIFSContext context = server().context(props);
                try {
                    try {
                        assertEquals(expected, work(base, content, context), "cut at reply " + cut);
                    } catch (final IOException e) {
                        failures++;
                    }
                    cutAt.set(0);
                    assertEquals(expected, work(base, content, context), "after the cut at reply " + cut);
                } finally {
                    context.close();
                }
            }
            assertTrue(failures > 0, "no cut was ever noticed");
        }
    }

    /** What the work finds, in a form two runs can be compared by. */
    private static List<String> work(final String base, final byte[] content, final CIFSContext context) throws IOException {
        final List<String> found = new ArrayList<>();
        try (SmbFile directory = new SmbFile(base, context); SmbFile file = new SmbFile(base + "data.bin", context)) {
            final String[] names = directory.list();
            Arrays.sort(names);
            found.addAll(Arrays.asList(names));
            found.add("length " + file.length());
            try (InputStream in = file.getInputStream()) {
                found.add("content " + Arrays.equals(content, in.readAllBytes()));
            }
            final List<String> entries = new ArrayList<>();
            for (final ACE ace : file.getSecurity(true)) {
                entries.add(ace.getSID().toDisplayString() + " " + ace.getAccessMask());
            }
            entries.sort(null);
            found.addAll(entries);
        }
        return found;
    }
}
