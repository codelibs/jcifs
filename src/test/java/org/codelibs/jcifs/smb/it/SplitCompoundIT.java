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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Properties;

import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Requests that go to the server in parts, as they do when it grants too few credits for the whole. Here the
 * configuration keeps the parts apart instead: all of them, or only the first from the rest.
 */
@RequiresDialect(DialectVersion.SMB202)
class SplitCompoundIT extends AbstractSmbIT {

    private static final String FIRST_ALONE = "Smb2CreateRequest";

    private static final String EACH_ALONE = "Smb2CreateRequest,Smb2SetInfoRequest";

    private SmbFile workDir;

    @BeforeEach
    void createFile() throws Exception {
        this.workDir = createWorkDir(server().context(), server().share());
        writeFile(this.workDir, "file.txt", "content").close();
    }

    @AfterEach
    void removeFile() {
        deleteQuietly(this.workDir);
    }

    private SmbFile directory(final String apart) throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("jcifs.client.disallowCompound", apart);
        return new SmbFile(this.workDir.getURL().toString(), server().context(properties));
    }

    @ParameterizedTest
    @ValueSource(strings = { FIRST_ALONE, EACH_ALONE })
    @DisplayName("a rename sent in parts succeeds")
    void rename(final String apart) throws Exception {
        try (SmbFile directory = directory(apart);
                SmbFile file = new SmbFile(directory, "file.txt");
                SmbFile renamed = new SmbFile(directory, "renamed.txt")) {
            file.renameTo(renamed);

            assertTrue(renamed.exists());
            assertFalse(file.exists());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { FIRST_ALONE, EACH_ALONE })
    @DisplayName("a change of time sent in parts succeeds")
    void setTime(final String apart) throws Exception {
        final long time = 1_000_000_000_000L;
        try (SmbFile directory = directory(apart); SmbFile file = new SmbFile(directory, "file.txt")) {
            file.setLastModified(time);

            assertEquals(time, file.lastModified());
        }
    }
}
